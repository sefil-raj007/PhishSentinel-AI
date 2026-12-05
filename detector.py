"""Offline, educational phishing email analysis. Never visits URLs."""
import csv
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

DATA = Path(__file__).parent / 'data' / 'emails.csv'
RULES = [
    ('Urgency or pressure', r'\b(urgent|immediately|act now|within \d+ hours?|final notice|deadline today)\b', 12),
    ('Sensitive information request', r'\b(password|otp|one.time password|login credentials|pin number|card details|security code)\b', 22),
    ('Threat or consequence', r'\b(suspend(?:ed|sion)?|account (?:closure|locked|disabled)|terminate|lose access)\b', 15),
    ('Unusual payment request', r'\b(gift cards?|wire transfer|new bank details|crypto(?:currency)?)\b', 15),
    ('Impersonation language', r'\b(ceo|it support|security team|bank support|account department)\b', 5),
    ('Action request', r'\b(click (?:here|the link)|verify (?:your|the) account|confirm your identity|update your (?:account|details))\b', 10),
]
URL = re.compile(r'https?://[^\s<>"\']+', re.I)

def load_data(path=DATA):
    with open(path, encoding='utf-8', newline='') as f:
        rows = list(csv.DictReader(f))
    return [r['text'] for r in rows], [r['label'] for r in rows]

def make_model():
    return Pipeline([('tfidf', TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True)),
                     ('classifier', LogisticRegression(max_iter=1000, random_state=42, class_weight='balanced'))])

def train_model(path=DATA):
    texts, labels = load_data(path)
    return make_model().fit(texts, labels)

def analyze_email(model, subject='', body='', sender='', attachments=''):
    text = f'{subject}\n{body}'.strip()
    if not text:
        raise ValueError('Enter a subject or email body.')
    prob = float(model.predict_proba([text])[0][list(model.classes_).index('phishing')])
    signals = []
    def flag(name, weight, evidence):
        signals.append({'signal': name, 'weight': weight, 'evidence': evidence})
    for name, pattern, weight in RULES:
        match = re.search(pattern, text, re.I)
        if match:
            flag(name, weight, match.group())
    urls = list(dict.fromkeys(u.rstrip('.,;!?)\u005d') for u in URL.findall(text)))
    for url in urls:
        try:
            parsed = urlsplit(url)
            host = parsed.hostname or ''
            if parsed.scheme == 'http': flag('Unencrypted URL', 8, host)
            try:
                ipaddress.ip_address(host)
                flag('IP-address URL', 18, host)
            except ValueError:
                pass
            if parsed.username is not None: flag('URL contains user information', 15, host)
            if host.startswith('xn--') or '.xn--' in host: flag('Internationalized domain (review)', 8, host)
            if host.lower() in {'bit.ly', 'tinyurl.com', 't.co'}: flag('Shortened URL (review)', 8, host)
        except ValueError:
            flag('Malformed URL', 8, 'URL parsing failed')
    if sender and not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', sender.strip()):
        flag('Unusual sender format', 5, 'Sender address format requires review')
    for item in re.split(r'[,;\n]', attachments):
        if re.search(r'\.(exe|scr|js|vbs|bat|cmd|ps1|hta|lnk|iso|docm|xlsm)$', item.strip(), re.I):
            flag('Potentially risky attachment extension', 20, item.strip())
    # Cap repeated indicators to prevent one repeated URL dominating the score.
    weights = {}
    for s in signals:
        weights[s['signal']] = max(weights.get(s['signal'], 0), s['weight'])
    heuristic = min(100, sum(weights.values()))
    score = round(0.55 * prob * 100 + 0.45 * heuristic)
    if score >= 75: verdict, action = 'Critical', 'Quarantine'
    elif score >= 50: verdict, action = 'High', 'Review'
    elif score >= 25: verdict, action = 'Medium', 'Warn User'
    else: verdict, action = 'Low', 'Deliver (subject to normal checks)'
    return {'risk_score': score, 'verdict': verdict, 'recommended_action': action,
            'model_probability': round(prob, 4), 'heuristic_score': heuristic,
            'signals': signals, 'url_count': len(urls)}
