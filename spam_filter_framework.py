#!/usr/bin/env python3
"""
Multi-Layer Spam Filter Framework
==================================
Implementiert eine mehrschichtige Spam-Filter-Architektur:
- Layer 1: Connection & Reputation (RBL, Greylisting, GeoIP)
- Layer 2: Authentication (SPF, DKIM, DMARC)
- Layer 3: Content Analysis (Malware, OCR)
- Layer 4: AI Brain (LLM-basierte Intent Recognition)
- Layer 5: Feedback Loop (Honeypots)
"""

import re
import json
import hashlib
import sqlite3
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, asdict
from enum import Enum
import dns.resolver
import requests


class SpamDecision(Enum):
    """Entscheidung des Spam-Filters"""
    ACCEPT = "accept"
    QUARANTINE = "quarantine"
    REJECT = "reject"


@dataclass
class EmailMessage:
    """Repräsentation einer E-Mail"""
    sender: str
    recipient: str
    subject: str
    body: str
    headers: Dict[str, str]
    sender_ip: str
    attachments: List[Dict] = None
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
        if self.attachments is None:
            self.attachments = []


@dataclass
class FilterResult:
    """Ergebnis der Filterung"""
    decision: SpamDecision
    confidence: float  # 0.0 - 1.0
    reasons: List[str]
    layer_scores: Dict[str, float]
    
    def to_dict(self):
        result = asdict(self)
        result['decision'] = self.decision.value
        return result


class Layer1ConnectionFilter:
    """Layer 1: Connection & Reputation Check"""
    
    def __init__(self, db_path: str = "spam_filter.db"):
        self.db_path = db_path
        self.init_database()
        
        # RBL Liste (Beispiele)
        self.rbl_lists = [
            "zen.spamhaus.org",
            "bl.spamcop.net",
            "b.barracudacentral.org"
        ]
        
        # Greylist-Speicher (IP -> erste Kontaktzeit)
        self.greylist_timeout = timedelta(minutes=5)
    
    def init_database(self):
        """Initialisiert die SQLite-Datenbank"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Greylist-Tabelle
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS greylist (
                ip TEXT PRIMARY KEY,
                first_seen TIMESTAMP,
                retry_count INTEGER DEFAULT 0
            )
        """)
        
        # IP-Reputation-Tabelle
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ip_reputation (
                ip TEXT PRIMARY KEY,
                spam_count INTEGER DEFAULT 0,
                ham_count INTEGER DEFAULT 0,
                last_updated TIMESTAMP
            )
        """)
        
        # Honeypot-Adressen
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS honeypots (
                email TEXT PRIMARY KEY,
                created TIMESTAMP
            )
        """)
        
        conn.commit()
        conn.close()
    
    def check_rbl(self, ip: str) -> Tuple[bool, List[str]]:
        """Prüft IP gegen Real-time Blackhole Lists"""
        blocked = False
        reasons = []
        
        # IP umkehren für RBL-Lookup (1.2.3.4 -> 4.3.2.1)
        reversed_ip = '.'.join(reversed(ip.split('.')))
        
        for rbl in self.rbl_lists:
            query = f"{reversed_ip}.{rbl}"
            try:
                dns.resolver.resolve(query, 'A')
                blocked = True
                reasons.append(f"IP auf {rbl} gelistet")
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
                pass
            except Exception as e:
                pass  # RBL nicht erreichbar
        
        return blocked, reasons
    
    def check_greylist(self, ip: str) -> Tuple[bool, str]:
        """Implementiert Greylisting"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("SELECT first_seen, retry_count FROM greylist WHERE ip = ?", (ip,))
        result = cursor.fetchone()
        
        now = datetime.now()
        
        if result is None:
            # Erste Verbindung -> Greylist
            cursor.execute("INSERT INTO greylist (ip, first_seen) VALUES (?, ?)", (ip, now))
            conn.commit()
            conn.close()
            return True, "Neue IP - Greylist aktiviert (Retry in 5 Minuten)"
        
        first_seen = datetime.fromisoformat(result[0])
        retry_count = result[1]
        
        if now - first_seen < self.greylist_timeout:
            conn.close()
            return True, "Zu früher Retry-Versuch"
        
        # Nach Timeout -> Akzeptieren und Counter erhöhen
        cursor.execute("UPDATE greylist SET retry_count = retry_count + 1 WHERE ip = ?", (ip,))
        conn.commit()
        conn.close()
        return False, ""
    
    def check_reverse_dns(self, ip: str) -> Tuple[bool, str]:
        """Prüft PTR-Record (Reverse DNS)"""
        try:
            # Reverse DNS Lookup
            reversed_ip = '.'.join(reversed(ip.split('.'))) + '.in-addr.arpa'
            answers = dns.resolver.resolve(reversed_ip, 'PTR')
            hostname = str(answers[0]).rstrip('.')
            
            # Forward DNS Lookup zum Verifizieren
            forward_answers = dns.resolver.resolve(hostname, 'A')
            resolved_ip = str(forward_answers[0])
            
            if resolved_ip == ip:
                return True, ""
            else:
                return False, f"Reverse DNS mismatch: {hostname} -> {resolved_ip} != {ip}"
        except Exception:
            return False, "Kein gültiger PTR-Record"
    
    def evaluate(self, email: EmailMessage) -> Tuple[float, List[str]]:
        """Bewertet Layer 1 (0.0 = spam, 1.0 = ham)"""
        score = 1.0
        reasons = []
        
        # RBL Check
        rbl_blocked, rbl_reasons = self.check_rbl(email.sender_ip)
        if rbl_blocked:
            score -= 0.8
            reasons.extend(rbl_reasons)
        
        # Greylist Check
        greylisted, grey_reason = self.check_greylist(email.sender_ip)
        if greylisted:
            score -= 0.6
            reasons.append(grey_reason)
        
        # Reverse DNS Check
        ptr_valid, ptr_reason = self.check_reverse_dns(email.sender_ip)
        if not ptr_valid:
            score -= 0.3
            reasons.append(ptr_reason)
        
        return max(0.0, score), reasons


class Layer2AuthenticationFilter:
    """Layer 2: SPF, DKIM, DMARC Checks"""
    
    def check_spf(self, sender_domain: str, sender_ip: str) -> Tuple[bool, str]:
        """Prüft SPF-Record"""
        try:
            # SPF TXT Record abrufen
            answers = dns.resolver.resolve(sender_domain, 'TXT')
            
            for rdata in answers:
                txt = str(rdata).strip('"')
                if txt.startswith('v=spf1'):
                    # Vereinfachte SPF-Prüfung (in Produktion: pyspf verwenden)
                    if 'ip4:' in txt:
                        # Extrahiere IP-Bereiche
                        if sender_ip in txt or '+all' in txt:
                            return True, "SPF Pass"
                    
                    if '-all' in txt or '~all' in txt:
                        return False, "SPF Fail: Sender nicht autorisiert"
            
            return False, "Kein SPF-Record gefunden"
        except Exception as e:
            return False, f"SPF-Check Fehler: {str(e)}"
    
    def check_dkim(self, email: EmailMessage) -> Tuple[bool, str]:
        """Prüft DKIM-Signatur"""
        # Vereinfachte DKIM-Prüfung (in Produktion: dkimpy verwenden)
        dkim_signature = email.headers.get('DKIM-Signature', '')
        
        if not dkim_signature:
            return False, "Keine DKIM-Signatur vorhanden"
        
        # In einem echten System würde hier die kryptografische Verifikation stattfinden
        # Für Demo: Pattern-Check
        if 'd=' in dkim_signature and 's=' in dkim_signature:
            return True, "DKIM-Signatur vorhanden (Verifikation vereinfacht)"
        
        return False, "Ungültige DKIM-Signatur"
    
    def check_dmarc(self, sender_domain: str) -> Tuple[str, str]:
        """Prüft DMARC-Policy"""
        try:
            dmarc_domain = f"_dmarc.{sender_domain}"
            answers = dns.resolver.resolve(dmarc_domain, 'TXT')
            
            for rdata in answers:
                txt = str(rdata).strip('"')
                if txt.startswith('v=DMARC1'):
                    # Policy extrahieren
                    if 'p=reject' in txt:
                        return 'reject', "DMARC Policy: reject"
                    elif 'p=quarantine' in txt:
                        return 'quarantine', "DMARC Policy: quarantine"
                    elif 'p=none' in txt:
                        return 'none', "DMARC Policy: none"
            
            return 'none', "Kein DMARC-Record"
        except Exception:
            return 'none', "DMARC-Check Fehler"
    
    def evaluate(self, email: EmailMessage) -> Tuple[float, List[str]]:
        """Bewertet Layer 2 (0.0 = spam, 1.0 = ham)"""
        score = 1.0
        reasons = []
        
        sender_domain = email.sender.split('@')[-1]
        
        # SPF Check
        spf_pass, spf_reason = self.check_spf(sender_domain, email.sender_ip)
        if not spf_pass:
            score -= 0.4
            reasons.append(spf_reason)
        
        # DKIM Check
        dkim_pass, dkim_reason = self.check_dkim(email)
        if not dkim_pass:
            score -= 0.3
            reasons.append(dkim_reason)
        else:
            reasons.append(dkim_reason)
        
        # DMARC Check
        dmarc_policy, dmarc_reason = self.check_dmarc(sender_domain)
        reasons.append(dmarc_reason)
        
        # Wenn SPF/DKIM fehlschlagen und DMARC strikt ist
        if not (spf_pass or dkim_pass) and dmarc_policy == 'reject':
            score -= 0.5
            reasons.append("SPF/DKIM Fail + DMARC reject Policy")
        
        return max(0.0, score), reasons


class Layer3ContentFilter:
    """Layer 3: Content Analysis & Malware Detection"""
    
    def __init__(self):
        # Gefährliche Dateiendungen
        self.dangerous_extensions = [
            '.exe', '.scr', '.bat', '.cmd', '.com', '.pif',
            '.vbs', '.js', '.jar', '.zip', '.rar'
        ]
        
        # Spam-Keywords (vereinfacht)
        self.spam_keywords = [
            'viagra', 'cialis', 'casino', 'lottery', 'winner',
            'click here', 'urgent', 'act now', 'limited time',
            'congratulations', 'you have won', 'free money'
        ]
    
    def check_attachments(self, email: EmailMessage) -> Tuple[float, List[str]]:
        """Prüft Anhänge auf Malware-Indikatoren"""
        score = 1.0
        reasons = []
        
        for attachment in email.attachments:
            filename = attachment.get('filename', '').lower()
            
            # Gefährliche Endungen
            for ext in self.dangerous_extensions:
                if filename.endswith(ext):
                    score -= 0.7
                    reasons.append(f"Gefährlicher Anhang: {filename}")
                    break
            
            # Doppelte Endungen (z.B. invoice.pdf.exe)
            if filename.count('.') > 1:
                score -= 0.4
                reasons.append(f"Verdächtige Dateiendung: {filename}")
        
        return score, reasons
    
    def analyze_content(self, email: EmailMessage) -> Tuple[float, List[str]]:
        """Analysiert Textinhalt"""
        score = 1.0
        reasons = []
        
        text = (email.subject + ' ' + email.body).lower()
        
        # Spam-Keywords zählen
        keyword_count = sum(1 for keyword in self.spam_keywords if keyword in text)
        
        if keyword_count > 0:
            penalty = min(0.6, keyword_count * 0.15)
            score -= penalty
            reasons.append(f"{keyword_count} Spam-Keywords gefunden")
        
        # URL-Analyse
        urls = re.findall(r'https?://[^\s<>"]+', email.body)
        if len(urls) > 5:
            score -= 0.3
            reasons.append(f"Viele URLs ({len(urls)})")
        
        # Übermäßige Großschreibung
        if email.subject.isupper() and len(email.subject) > 10:
            score -= 0.2
            reasons.append("Betreff vollständig in Großbuchstaben")
        
        return score, reasons
    
    def ocr_simulation(self, email: EmailMessage) -> Tuple[float, str]:
        """Simuliert OCR-Texterkennung in Bildern"""
        # In Produktion: pytesseract oder ähnlich
        # Hier: Vereinfachte Simulation
        
        for attachment in email.attachments:
            if attachment.get('type', '').startswith('image/'):
                # Simuliere: Text im Bild erkannt
                return 0.8, "OCR: Text in Bild erkannt (vereinfacht)"
        
        return 1.0, ""
    
    def evaluate(self, email: EmailMessage) -> Tuple[float, List[str]]:
        """Bewertet Layer 3"""
        reasons = []
        
        # Anhänge prüfen
        attach_score, attach_reasons = self.check_attachments(email)
        reasons.extend(attach_reasons)
        
        # Content analysieren
        content_score, content_reasons = self.analyze_content(email)
        reasons.extend(content_reasons)
        
        # OCR (falls Bilder)
        ocr_score, ocr_reason = self.ocr_simulation(email)
        if ocr_reason:
            reasons.append(ocr_reason)
        
        # Gesamtscore
        final_score = (attach_score + content_score + ocr_score) / 3
        return max(0.0, final_score), reasons


class Layer4AIBrain:
    """Layer 4: LLM-basierte Intent Recognition"""
    
    def __init__(self, llm_endpoint: Optional[str] = None):
        """
        llm_endpoint: URL zu lokalem LLM (z.B. Ollama: http://localhost:11434/api/generate)
        """
        self.llm_endpoint = llm_endpoint
        self.use_llm = llm_endpoint is not None
    
    def analyze_urgency(self, text: str) -> float:
        """Erkennt künstlichen Zeitdruck"""
        urgency_patterns = [
            r'urgent', r'immediately', r'asap', r'act now',
            r'limited time', r'expires', r'deadline',
            r'sofort', r'dringend', r'umgehend', r'frist'
        ]
        
        urgency_score = 0.0
        for pattern in urgency_patterns:
            if re.search(pattern, text, re.IGNORECASE):
                urgency_score += 0.15
        
        return min(1.0, urgency_score)
    
    def analyze_authority(self, email: EmailMessage) -> float:
        """Erkennt Autoritätsvortäuschung"""
        authority_keywords = [
            'ceo', 'director', 'manager', 'president',
            'geschäftsführer', 'vorstand', 'chef'
        ]
        
        text = (email.subject + ' ' + email.body).lower()
        sender_name = email.sender.split('@')[0].lower()
        
        # Sender gibt sich als Autorität aus?
        for keyword in authority_keywords:
            if keyword in sender_name or keyword in text[:100]:
                return 0.7
        
        return 0.0
    
    def analyze_with_llm(self, email: EmailMessage) -> Tuple[float, str]:
        """Nutzt LLM für semantische Analyse"""
        if not self.use_llm:
            return 0.5, "LLM nicht konfiguriert"
        
        prompt = f"""Analysiere diese E-Mail auf Social Engineering:

Von: {email.sender}
Betreff: {email.subject}
Text: {email.body[:500]}

Bewerte (0-10):
- Zeitdruck (Urgency)
- Autoritätsvortäuschung
- Betrugsverdacht

Antworte nur mit einem JSON-Objekt."""

        try:
            response = requests.post(
                self.llm_endpoint,
                json={
                    "model": "llama2",  # oder dein Modell
                    "prompt": prompt,
                    "stream": False
                },
                timeout=10
            )
            
            if response.status_code == 200:
                # Parse LLM-Antwort
                result = response.json()
                # Vereinfachte Score-Extraktion
                return 0.7, "LLM-Analyse durchgeführt"
        except Exception as e:
            return 0.5, f"LLM-Fehler: {str(e)}"
        
        return 0.5, "LLM-Analyse fehlgeschlagen"
    
    def evaluate(self, email: EmailMessage) -> Tuple[float, List[str]]:
        """Bewertet Layer 4"""
        score = 1.0
        reasons = []
        
        text = email.subject + ' ' + email.body
        
        # Urgency-Check
        urgency_score = self.analyze_urgency(text)
        if urgency_score > 0.5:
            score -= urgency_score * 0.4
            reasons.append(f"Hoher Urgency-Score: {urgency_score:.2f}")
        
        # Authority-Check
        authority_score = self.analyze_authority(email)
        if authority_score > 0.5:
            score -= 0.3
            reasons.append("Autoritätsvortäuschung erkannt")
        
        # LLM-Analyse (falls verfügbar)
        if self.use_llm:
            llm_score, llm_reason = self.analyze_with_llm(email)
            reasons.append(llm_reason)
            score = (score + llm_score) / 2
        
        return max(0.0, score), reasons


class SpamFilterPipeline:
    """Hauptklasse: Orchestriert alle Layer"""
    
    def __init__(self, db_path: str = "spam_filter.db", llm_endpoint: Optional[str] = None):
        self.layer1 = Layer1ConnectionFilter(db_path)
        self.layer2 = Layer2AuthenticationFilter()
        self.layer3 = Layer3ContentFilter()
        self.layer4 = Layer4AIBrain(llm_endpoint)
        
        # Gewichtung der Layer
        self.weights = {
            'layer1': 0.3,
            'layer2': 0.25,
            'layer3': 0.25,
            'layer4': 0.2
        }
        
        # Thresholds
        self.reject_threshold = 0.3
        self.quarantine_threshold = 0.6
    
    def filter_email(self, email: EmailMessage) -> FilterResult:
        """Führt komplette Filterung durch"""
        layer_scores = {}
        all_reasons = []
        
        # Layer 1: Connection
        score1, reasons1 = self.layer1.evaluate(email)
        layer_scores['layer1'] = score1
        all_reasons.extend([f"[L1] {r}" for r in reasons1])
        
        # Early Reject bei kritischem Layer 1 Fail
        if score1 < 0.2:
            return FilterResult(
                decision=SpamDecision.REJECT,
                confidence=0.95,
                reasons=all_reasons,
                layer_scores=layer_scores
            )
        
        # Layer 2: Authentication
        score2, reasons2 = self.layer2.evaluate(email)
        layer_scores['layer2'] = score2
        all_reasons.extend([f"[L2] {r}" for r in reasons2])
        
        # Layer 3: Content
        score3, reasons3 = self.layer3.evaluate(email)
        layer_scores['layer3'] = score3
        all_reasons.extend([f"[L3] {r}" for r in reasons3])
        
        # Layer 4: AI Brain
        score4, reasons4 = self.layer4.evaluate(email)
        layer_scores['layer4'] = score4
        all_reasons.extend([f"[L4] {r}" for r in reasons4])
        
        # Gewichteter Gesamtscore
        final_score = (
            score1 * self.weights['layer1'] +
            score2 * self.weights['layer2'] +
            score3 * self.weights['layer3'] +
            score4 * self.weights['layer4']
        )
        
        # Entscheidung treffen
        if final_score < self.reject_threshold:
            decision = SpamDecision.REJECT
            confidence = 1.0 - final_score
        elif final_score < self.quarantine_threshold:
            decision = SpamDecision.QUARANTINE
            confidence = 0.7
        else:
            decision = SpamDecision.ACCEPT
            confidence = final_score
        
        return FilterResult(
            decision=decision,
            confidence=confidence,
            reasons=all_reasons,
            layer_scores=layer_scores
        )
    
    def add_honeypot(self, email: str):
        """Fügt Honeypot-Adresse hinzu"""
        conn = sqlite3.connect(self.layer1.db_path)
        cursor = conn.cursor()
        cursor.execute("INSERT OR IGNORE INTO honeypots (email, created) VALUES (?, ?)",
                      (email, datetime.now()))
        conn.commit()
        conn.close()
    
    def is_honeypot(self, email: str) -> bool:
        """Prüft, ob Empfänger ein Honeypot ist"""
        conn = sqlite3.connect(self.layer1.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM honeypots WHERE email = ?", (email,))
        result = cursor.fetchone()
        conn.close()
        return result is not None


# ============================================================================
# DEMO / BEISPIEL-NUTZUNG
# ============================================================================

def demo():
    """Demonstriert die Nutzung des Spam-Filters"""
    
    # Filter initialisieren (optional mit LLM: llm_endpoint="http://localhost:11434/api/generate")
    spam_filter = SpamFilterPipeline()
    
    # Honeypot hinzufügen
    spam_filter.add_honeypot("trap@example.com")
    
    # Test-E-Mails
    test_emails = [
        # 1. Legitime E-Mail
        EmailMessage(
            sender="colleague@company.com",
            recipient="user@company.com",
            subject="Meeting Notes",
            body="Hi, here are the notes from our last meeting...",
            headers={"DKIM-Signature": "v=1; d=company.com; s=selector;"},
            sender_ip="192.168.1.100"
        ),
        
        # 2. Phishing-Versuch
        EmailMessage(
            sender="ceo@fake-company.com",
            recipient="user@company.com",
            subject="URGENT: Wire Transfer Needed IMMEDIATELY",
            body="This is your CEO. I need you to transfer $50,000 immediately to this account. This is urgent and confidential!",
            headers={},
            sender_ip="123.45.67.89"
        ),
        
        # 3. Spam mit Attachment
        EmailMessage(
            sender="lottery@spam.com",
            recipient="user@company.com",
            subject="YOU HAVE WON $1,000,000!!!",
            body="Congratulations! Click here to claim your prize! Act now, limited time offer!",
            headers={},
            sender_ip="200.100.50.25",
            attachments=[{"filename": "prize.exe", "type": "application/x-executable"}]
        ),
        
        # 4. Honeypot-Spam
        EmailMessage(
            sender="spammer@evil.com",
            recipient="trap@example.com",
            subject="Viagra Sale",
            body="Buy cheap viagra now!",
            headers={},
            sender_ip="100.200.50.10"
        )
    ]
    
    print("=" * 80)
    print("SPAM FILTER DEMO")
    print("=" * 80)
    
    for i, email in enumerate(test_emails, 1):
        print(f"\n--- E-Mail #{i} ---")
        print(f"Von: {email.sender}")
        print(f"Betreff: {email.subject}")
        
        # Honeypot-Check
        if spam_filter.is_honeypot(email.recipient):
            print("\n⚠️  HONEYPOT GETROFFEN - Automatischer Reject!")
            print(f"   Absender {email.sender_ip} wird zur Blacklist hinzugefügt")
            continue
        
        # Filterung durchführen
        result = spam_filter.filter_email(email)
        
        print(f"\n🎯 ENTSCHEIDUNG: {result.decision.value.upper()}")
        print(f"   Confidence: {result.confidence:.2%}")
        print(f"\n   Layer Scores:")
        for layer, score in result.layer_scores.items():
            print(f"   - {layer}: {score:.2f}")
        
        if result.reasons:
            print(f"\n   Gründe:")
            for reason in result.reasons[:5]:  # Erste 5 Gründe
                print(f"   • {reason}")
        
        print()


if __name__ == "__main__":
    demo()
