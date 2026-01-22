#!/usr/bin/env python3
"""
Rspamd Integration Module
==========================
Integriert den Multi-Layer Spam Filter mit Rspamd via Redis und HTTP API.

Rspamd ist ein hochperformanter Mail-Filter, der:
- Via Redis Pub/Sub kommuniziert
- HTTP API für externe Checks bietet
- Lua-Skripte für Custom Rules unterstützt

Dieser Wrapper ermöglicht die Anbindung des Python-Filters an Rspamd.
"""

import json
import redis
import asyncio
from typing import Dict, Optional
from spam_filter_framework import (
    SpamFilterPipeline, EmailMessage, SpamDecision
)
from flask import Flask, request, jsonify
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class RspamdIntegration:
    """Integration mit Rspamd über Redis und HTTP"""
    
    def __init__(
        self,
        spam_filter: SpamFilterPipeline,
        redis_host: str = 'localhost',
        redis_port: int = 6379,
        redis_db: int = 0
    ):
        self.spam_filter = spam_filter
        self.redis_client = redis.Redis(
            host=redis_host,
            port=redis_port,
            db=redis_db,
            decode_responses=True
        )
        self.pubsub = self.redis_client.pubsub()
        
    def parse_rspamd_message(self, data: Dict) -> EmailMessage:
        """Konvertiert Rspamd-Format zu EmailMessage"""
        return EmailMessage(
            sender=data.get('from', ''),
            recipient=data.get('rcpt', [''])[0] if data.get('rcpt') else '',
            subject=data.get('subject', ''),
            body=data.get('body', ''),
            headers=data.get('headers', {}),
            sender_ip=data.get('ip', '0.0.0.0'),
            attachments=data.get('attachments', [])
        )
    
    def format_rspamd_response(self, result) -> Dict:
        """Formatiert Ergebnis für Rspamd"""
        # Rspamd erwartet numerische Scores
        # Positiv = Spam, Negativ = Ham
        base_score = (1.0 - result.layer_scores.get('layer1', 0.5)) * 10
        
        response = {
            'action': result.decision.value,
            'score': base_score,
            'symbols': {},
            'messages': result.reasons
        }
        
        # Symbole für Rspamd (können in Regeln verwendet werden)
        for layer, score in result.layer_scores.items():
            symbol_name = f"CUSTOM_{layer.upper()}"
            response['symbols'][symbol_name] = {
                'score': (1.0 - score) * 5,
                'options': []
            }
        
        return response
    
    async def listen_redis(self):
        """Hört auf Redis Pub/Sub für eingehende Mails"""
        self.pubsub.subscribe('rspamd:emails')
        
        logger.info("Listening on Redis channel 'rspamd:emails'...")
        
        for message in self.pubsub.listen():
            if message['type'] == 'message':
                try:
                    data = json.loads(message['data'])
                    email = self.parse_rspamd_message(data)
                    
                    logger.info(f"Processing: {email.subject} from {email.sender}")
                    
                    # Filter anwenden
                    result = self.spam_filter.filter_email(email)
                    
                    # Ergebnis zurück über Redis
                    response = self.format_rspamd_response(result)
                    response_key = f"rspamd:result:{data.get('message_id', 'unknown')}"
                    self.redis_client.setex(
                        response_key,
                        300,  # TTL: 5 Minuten
                        json.dumps(response)
                    )
                    
                    logger.info(f"Decision: {result.decision.value} (confidence: {result.confidence:.2%})")
                    
                except Exception as e:
                    logger.error(f"Error processing message: {e}")


def create_http_api(spam_filter: SpamFilterPipeline) -> Flask:
    """Erstellt Flask HTTP API für Rspamd"""
    
    app = Flask(__name__)
    
    @app.route('/check', methods=['POST'])
    def check_email():
        """
        Endpoint für Rspamd External Check
        
        Rspamd sendet POST mit JSON:
        {
            "from": "sender@example.com",
            "rcpt": ["recipient@example.com"],
            "subject": "...",
            "body": "...",
            "headers": {...},
            "ip": "1.2.3.4"
        }
        """
        try:
            data = request.get_json()
            
            # E-Mail parsen
            email = EmailMessage(
                sender=data.get('from', ''),
                recipient=data.get('rcpt', [''])[0] if data.get('rcpt') else '',
                subject=data.get('subject', ''),
                body=data.get('body', ''),
                headers=data.get('headers', {}),
                sender_ip=data.get('ip', '0.0.0.0'),
                attachments=data.get('attachments', [])
            )
            
            # Honeypot-Check
            if spam_filter.is_honeypot(email.recipient):
                return jsonify({
                    'action': 'reject',
                    'score': 100,
                    'message': 'Honeypot triggered'
                })
            
            # Filter anwenden
            result = spam_filter.filter_email(email)
            
            # Response formatieren
            response = {
                'action': result.decision.value,
                'confidence': result.confidence,
                'score': (1.0 - result.confidence) * 10,
                'layer_scores': result.layer_scores,
                'reasons': result.reasons
            }
            
            logger.info(f"Check: {email.subject} -> {result.decision.value}")
            
            return jsonify(response)
            
        except Exception as e:
            logger.error(f"Error in /check: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/health', methods=['GET'])
    def health():
        """Health Check"""
        return jsonify({'status': 'ok'})
    
    @app.route('/stats', methods=['GET'])
    def stats():
        """Gibt Statistiken zurück"""
        # Könnte erweitert werden mit Redis-Daten
        return jsonify({
            'filters_active': 4,
            'honeypots': 0  # Aus DB abrufen
        })
    
    return app


# ============================================================================
# RSPAMD LUA-SKRIPT (Beispiel)
# ============================================================================

RSPAMD_LUA_SCRIPT = """
-- /etc/rspamd/local.d/external_spam_filter.lua
-- Integriert Python Spam Filter via HTTP

local function check_external_filter(task)
    local rspamd_http = require "rspamd_http"
    
    -- E-Mail-Daten sammeln
    local email_data = {
        from = task:get_from('smtp')[1].addr,
        rcpt = task:get_recipients('smtp'),
        subject = task:get_header('Subject'),
        body = task:get_text_parts()[1]:get_content(),
        headers = task:get_headers(),
        ip = task:get_from_ip():to_string()
    }
    
    -- An Python API senden
    rspamd_http.request({
        task = task,
        url = 'http://localhost:5000/check',
        body = ucl.to_format(email_data, 'json'),
        callback = function(err, code, body)
            if err then
                rspamd_logger.errx(task, 'External filter error: %s', err)
                return
            end
            
            local response = ucl.parser():parse_string(body)
            
            -- Score setzen
            if response.action == 'reject' then
                task:set_pre_result('reject', 'External filter: spam detected')
            elseif response.action == 'quarantine' then
                task:insert_result('EXTERNAL_QUARANTINE', response.score)
            end
            
            -- Layer-Scores als Symbole
            for layer, score in pairs(response.layer_scores) do
                local symbol_name = 'CUSTOM_' .. string.upper(layer)
                task:insert_result(symbol_name, score * 5)
            end
        end,
        method = 'POST',
        headers = {['Content-Type'] = 'application/json'}
    })
end

-- Callback registrieren
rspamd_config:register_symbol({
    name = 'EXTERNAL_SPAM_FILTER',
    type = 'prefilter',
    callback = check_external_filter,
    priority = 10
})
"""


# ============================================================================
# DOCKER COMPOSE (Beispiel-Deployment)
# ============================================================================

DOCKER_COMPOSE = """
version: '3.8'

services:
  redis:
    image: redis:7-alpine
    ports:
      - "6379:6379"
    volumes:
      - redis_data:/data
    restart: unless-stopped

  rspamd:
    image: rspamd/rspamd:latest
    ports:
      - "11333:11333"  # Web UI
      - "11334:11334"  # Worker
    volumes:
      - ./rspamd/local.d:/etc/rspamd/local.d
      - ./rspamd/override.d:/etc/rspamd/override.d
    depends_on:
      - redis
    environment:
      - REDIS_HOST=redis
    restart: unless-stopped

  spam-filter:
    build: .
    ports:
      - "5000:5000"
    volumes:
      - ./data:/data
    environment:
      - REDIS_HOST=redis
      - REDIS_PORT=6379
      - DB_PATH=/data/spam_filter.db
    depends_on:
      - redis
    restart: unless-stopped
    command: python3 rspamd_integration.py --http

  ollama:
    image: ollama/ollama:latest
    ports:
      - "11434:11434"
    volumes:
      - ollama_data:/root/.ollama
    restart: unless-stopped
    # Optional: GPU Support
    # deploy:
    #   resources:
    #     reservations:
    #       devices:
    #         - driver: nvidia
    #           count: 1
    #           capabilities: [gpu]

volumes:
  redis_data:
  ollama_data:
"""


# ============================================================================
# DOCKERFILE
# ============================================================================

DOCKERFILE = """
FROM python:3.11-slim

WORKDIR /app

# System-Dependencies
RUN apt-get update && apt-get install -y \\
    gcc \\
    libpq-dev \\
    && rm -rf /var/lib/apt/lists/*

# Python-Dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# App-Code
COPY spam_filter_framework.py .
COPY rspamd_integration.py .

# Port
EXPOSE 5000

# Default Command
CMD ["python3", "rspamd_integration.py", "--http"]
"""


# ============================================================================
# REQUIREMENTS.TXT
# ============================================================================

REQUIREMENTS = """
flask==3.0.0
redis==5.0.1
dnspython==2.4.2
requests==2.31.0
"""


# ============================================================================
# MAIN / CLI
# ============================================================================

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description='Rspamd Integration for Spam Filter')
    parser.add_argument('--http', action='store_true', help='Start HTTP API server')
    parser.add_argument('--redis', action='store_true', help='Start Redis listener')
    parser.add_argument('--port', type=int, default=5000, help='HTTP port')
    parser.add_argument('--host', type=str, default='0.0.0.0', help='HTTP host')
    parser.add_argument('--llm', type=str, help='LLM endpoint (e.g., http://localhost:11434/api/generate)')
    
    args = parser.parse_args()
    
    # Spam Filter initialisieren
    spam_filter = SpamFilterPipeline(llm_endpoint=args.llm)
    
    if args.http:
        # HTTP API starten
        app = create_http_api(spam_filter)
        logger.info(f"Starting HTTP API on {args.host}:{args.port}")
        app.run(host=args.host, port=args.port)
    
    elif args.redis:
        # Redis Listener starten
        integration = RspamdIntegration(spam_filter)
        logger.info("Starting Redis listener...")
        asyncio.run(integration.listen_redis())
    
    else:
        print("Bitte --http oder --redis angeben")
        print("\nBeispiele:")
        print("  HTTP API:    python3 rspamd_integration.py --http")
        print("  Redis:       python3 rspamd_integration.py --redis")
        print("  Mit LLM:     python3 rspamd_integration.py --http --llm http://localhost:11434/api/generate")
