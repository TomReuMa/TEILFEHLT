#!/usr/bin/env python3
"""
Spam Filter Visualisierung
===========================
Erstellt Statistiken und Visualisierungen der Filter-Performance
"""

import sqlite3
import json
from datetime import datetime, timedelta
from collections import defaultdict


class SpamFilterStats:
    """Statistik-Analyse des Spam-Filters"""
    
    def __init__(self, db_path: str = "spam_filter.db"):
        self.db_path = db_path
    
    def get_ip_stats(self, limit: int = 20):
        """Top IPs nach Spam-Versuchen"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT ip, spam_count, ham_count, last_updated
            FROM ip_reputation
            ORDER BY spam_count DESC
            LIMIT ?
        """, (limit,))
        
        results = cursor.fetchall()
        conn.close()
        
        print("\n" + "=" * 80)
        print("TOP SPAM-IPs")
        print("=" * 80)
        print(f"{'IP':<20} {'Spam':<10} {'Ham':<10} {'Zuletzt':<20}")
        print("-" * 80)
        
        for ip, spam, ham, last_updated in results:
            print(f"{ip:<20} {spam:<10} {ham:<10} {last_updated:<20}")
    
    def get_greylist_stats(self):
        """Greylist-Statistiken"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Gesamt-Anzahl
        cursor.execute("SELECT COUNT(*) FROM greylist")
        total = cursor.fetchone()[0]
        
        # Aktive (letzte 24h)
        yesterday = datetime.now() - timedelta(days=1)
        cursor.execute("""
            SELECT COUNT(*) FROM greylist
            WHERE first_seen > ?
        """, (yesterday,))
        active = cursor.fetchone()[0]
        
        # Erfolgreiche Retries
        cursor.execute("""
            SELECT COUNT(*) FROM greylist
            WHERE retry_count > 0
        """)
        successful = cursor.fetchone()[0]
        
        conn.close()
        
        print("\n" + "=" * 80)
        print("GREYLIST-STATISTIKEN")
        print("=" * 80)
        print(f"Gesamt gelistet: {total}")
        print(f"Aktiv (24h): {active}")
        print(f"Erfolgreiche Retries: {successful}")
        
        if total > 0:
            success_rate = (successful / total) * 100
            print(f"Erfolgsrate: {success_rate:.1f}%")
    
    def get_honeypot_stats(self):
        """Honeypot-Statistiken"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("SELECT email, created FROM honeypots")
        honeypots = cursor.fetchall()
        
        conn.close()
        
        print("\n" + "=" * 80)
        print("HONEYPOT-ADRESSEN")
        print("=" * 80)
        print(f"{'E-Mail':<40} {'Erstellt':<20}")
        print("-" * 80)
        
        for email, created in honeypots:
            print(f"{email:<40} {created:<20}")
    
    def generate_report(self):
        """Generiert kompletten Bericht"""
        print("\n" + "=" * 80)
        print("SPAM FILTER - STATISTIK-BERICHT")
        print(f"Erstellt: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 80)
        
        self.get_ip_stats()
        self.get_greylist_stats()
        self.get_honeypot_stats()
        
        print("\n" + "=" * 80)


def ascii_chart(data: dict, max_width: int = 50):
    """Erstellt ASCII-Chart"""
    if not data:
        return
    
    max_value = max(data.values())
    
    for label, value in sorted(data.items(), key=lambda x: x[1], reverse=True):
        bar_length = int((value / max_value) * max_width)
        bar = "█" * bar_length
        print(f"{label:<15} {bar} {value}")


def simulate_filtering_stats():
    """Simuliert Filter-Statistiken (für Demo)"""
    print("\n" + "=" * 80)
    print("LAYER-PERFORMANCE SIMULATION")
    print("=" * 80)
    
    layer_times = {
        "Layer 1": 75,
        "Layer 2": 45,
        "Layer 3": 30,
        "Layer 4": 1500
    }
    
    print("\nDurchschnittliche Verarbeitungszeit (ms):")
    ascii_chart(layer_times)
    
    print("\n" + "-" * 80)
    
    decisions = {
        "Accept": 850,
        "Quarantine": 120,
        "Reject": 30
    }
    
    print("\nFilter-Entscheidungen (letzte 1000 E-Mails):")
    ascii_chart(decisions)
    
    total = sum(decisions.values())
    print(f"\nGesamt: {total} E-Mails")
    print(f"Spam-Rate: {((decisions['Reject'] + decisions['Quarantine']) / total * 100):.1f}%")


def layer_score_distribution():
    """Zeigt Verteilung der Layer-Scores"""
    print("\n" + "=" * 80)
    print("LAYER-SCORE VERTEILUNG (Simulation)")
    print("=" * 80)
    
    layers = ["Layer 1", "Layer 2", "Layer 3", "Layer 4"]
    
    # Simulierte Scores
    for layer in layers:
        print(f"\n{layer}:")
        
        # Score-Bereiche
        ranges = {
            "0.0-0.2": 5,
            "0.2-0.4": 8,
            "0.4-0.6": 15,
            "0.6-0.8": 35,
            "0.8-1.0": 137
        }
        
        ascii_chart(ranges, max_width=40)


def main():
    """Hauptfunktion"""
    print("=" * 80)
    print("SPAM FILTER - STATISTIK & VISUALISIERUNG")
    print("=" * 80)
    
    # Echte Statistiken aus DB
    stats = SpamFilterStats()
    stats.generate_report()
    
    # Simulierte Performance-Daten
    simulate_filtering_stats()
    layer_score_distribution()
    
    print("\n" + "=" * 80)
    print("Hinweis: Einige Daten sind simuliert zu Demo-Zwecken.")
    print("Echte Daten würden nach Produktiv-Einsatz gesammelt werden.")
    print("=" * 80 + "\n")


if __name__ == "__main__":
    main()
