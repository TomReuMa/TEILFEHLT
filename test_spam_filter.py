#!/usr/bin/env python3
"""
Test-Suite für den Spam-Filter
================================
Testet alle Layer und die API-Integration
"""

import json
import requests
from spam_filter_framework import (
    SpamFilterPipeline, EmailMessage, SpamDecision
)


def test_layer1_rbl():
    """Test Layer 1: RBL-Check"""
    print("\n=== Test Layer 1: RBL-Check ===")
    spam_filter = SpamFilterPipeline()
    
    # Bekannte Spam-IP (Beispiel - in Praxis echte Spam-IP verwenden)
    email = EmailMessage(
        sender="spammer@evil.com",
        recipient="user@company.com",
        subject="Test",
        body="Test",
        headers={},
        sender_ip="127.0.0.2"  # Localhost für Test
    )
    
    result = spam_filter.filter_email(email)
    print(f"✓ Entscheidung: {result.decision.value}")
    print(f"  Layer 1 Score: {result.layer_scores.get('layer1', 0):.2f}")


def test_layer2_auth():
    """Test Layer 2: SPF/DKIM/DMARC"""
    print("\n=== Test Layer 2: Authentication ===")
    spam_filter = SpamFilterPipeline()
    
    # E-Mail ohne SPF/DKIM
    email = EmailMessage(
        sender="fake@suspicious-domain.xyz",
        recipient="user@company.com",
        subject="Urgent Request",
        body="Please transfer money immediately",
        headers={},
        sender_ip="192.168.1.1"
    )
    
    result = spam_filter.filter_email(email)
    print(f"✓ Entscheidung: {result.decision.value}")
    print(f"  Layer 2 Score: {result.layer_scores.get('layer2', 0):.2f}")
    print(f"  Gründe: {[r for r in result.reasons if '[L2]' in r]}")


def test_layer3_content():
    """Test Layer 3: Content-Analyse"""
    print("\n=== Test Layer 3: Content-Analyse ===")
    spam_filter = SpamFilterPipeline()
    
    # E-Mail mit Spam-Keywords und gefährlichem Anhang
    email = EmailMessage(
        sender="marketing@spam.com",
        recipient="user@company.com",
        subject="YOU HAVE WON $1,000,000!!!",
        body="Click here now! Limited time offer! Buy viagra cheap! Act now!",
        headers={},
        sender_ip="1.2.3.4",
        attachments=[
            {"filename": "invoice.pdf.exe", "type": "application/x-executable"}
        ]
    )
    
    result = spam_filter.filter_email(email)
    print(f"✓ Entscheidung: {result.decision.value}")
    print(f"  Layer 3 Score: {result.layer_scores.get('layer3', 0):.2f}")
    print(f"  Gründe: {[r for r in result.reasons if '[L3]' in r]}")


def test_layer4_ai():
    """Test Layer 4: AI-Analyse"""
    print("\n=== Test Layer 4: AI-Analyse ===")
    spam_filter = SpamFilterPipeline()
    
    # CEO-Fraud-Versuch
    email = EmailMessage(
        sender="ceo@fake-company.com",
        recipient="finance@company.com",
        subject="URGENT: Wire Transfer Needed",
        body="This is your CEO. I need you to transfer $50,000 immediately to account XYZ. This is urgent and confidential. Do not discuss with anyone.",
        headers={},
        sender_ip="100.200.50.10"
    )
    
    result = spam_filter.filter_email(email)
    print(f"✓ Entscheidung: {result.decision.value}")
    print(f"  Layer 4 Score: {result.layer_scores.get('layer4', 0):.2f}")
    print(f"  Gründe: {[r for r in result.reasons if '[L4]' in r]}")


def test_honeypot():
    """Test Layer 5: Honeypot"""
    print("\n=== Test Layer 5: Honeypot ===")
    spam_filter = SpamFilterPipeline()
    
    # Honeypot hinzufügen
    honeypot = "trap@example.com"
    spam_filter.add_honeypot(honeypot)
    
    # E-Mail an Honeypot
    email = EmailMessage(
        sender="scraper@evil.com",
        recipient=honeypot,
        subject="Special Offer",
        body="Click here to claim your prize",
        headers={},
        sender_ip="200.100.50.25"
    )
    
    is_honeypot = spam_filter.is_honeypot(email.recipient)
    print(f"✓ Honeypot erkannt: {is_honeypot}")
    
    if is_honeypot:
        print("  → Automatischer Reject + Blacklist-Eintrag")


def test_legitimate_email():
    """Test mit legitimer E-Mail"""
    print("\n=== Test: Legitime E-Mail ===")
    spam_filter = SpamFilterPipeline()
    
    email = EmailMessage(
        sender="colleague@company.com",
        recipient="user@company.com",
        subject="Meeting Notes",
        body="Hi, here are the notes from our last meeting. See you tomorrow!",
        headers={"DKIM-Signature": "v=1; d=company.com; s=selector;"},
        sender_ip="192.168.1.100"
    )
    
    result = spam_filter.filter_email(email)
    print(f"✓ Entscheidung: {result.decision.value}")
    print(f"  Confidence: {result.confidence:.2%}")
    print(f"  Layer Scores:")
    for layer, score in result.layer_scores.items():
        print(f"    {layer}: {score:.2f}")


def test_api_endpoint():
    """Test HTTP API (falls läuft)"""
    print("\n=== Test: HTTP API ===")
    
    url = "http://localhost:5000/check"
    payload = {
        "from": "test@example.com",
        "rcpt": ["user@company.com"],
        "subject": "Test Mail",
        "body": "This is a test email",
        "ip": "192.168.1.1"
    }
    
    try:
        response = requests.post(url, json=payload, timeout=5)
        if response.status_code == 200:
            result = response.json()
            print(f"✓ API Response:")
            print(f"  Action: {result.get('action')}")
            print(f"  Confidence: {result.get('confidence', 0):.2%}")
        else:
            print(f"✗ API Error: HTTP {response.status_code}")
    except requests.exceptions.ConnectionError:
        print("⚠️  API nicht erreichbar (starte mit: python3 rspamd_integration.py --http)")
    except Exception as e:
        print(f"✗ Error: {e}")


def test_performance():
    """Performance-Test"""
    print("\n=== Test: Performance ===")
    import time
    
    spam_filter = SpamFilterPipeline()
    
    email = EmailMessage(
        sender="test@example.com",
        recipient="user@company.com",
        subject="Performance Test",
        body="This is a performance test email",
        headers={},
        sender_ip="1.2.3.4"
    )
    
    # 10 Durchläufe
    iterations = 10
    start = time.time()
    
    for _ in range(iterations):
        result = spam_filter.filter_email(email)
    
    duration = time.time() - start
    avg_time = (duration / iterations) * 1000
    
    print(f"✓ {iterations} E-Mails gefiltert")
    print(f"  Durchschnitt: {avg_time:.2f} ms pro E-Mail")
    print(f"  Throughput: {iterations / duration:.2f} E-Mails/Sekunde")


def main():
    """Führt alle Tests aus"""
    print("=" * 80)
    print("SPAM FILTER TEST SUITE")
    print("=" * 80)
    
    tests = [
        test_layer1_rbl,
        test_layer2_auth,
        test_layer3_content,
        test_layer4_ai,
        test_honeypot,
        test_legitimate_email,
        test_api_endpoint,
        test_performance
    ]
    
    for test in tests:
        try:
            test()
        except Exception as e:
            print(f"\n✗ Test fehlgeschlagen: {e}")
    
    print("\n" + "=" * 80)
    print("TESTS ABGESCHLOSSEN")
    print("=" * 80)


if __name__ == "__main__":
    main()
