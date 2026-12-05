"""Evaluate a reproducible demo split; do not interpret as real-world accuracy."""
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from detector import load_data, make_model

if __name__ == '__main__':
    x, y = load_data()
    a, b, c, d = train_test_split(x, y, test_size=0.25, random_state=42, stratify=y)
    m = make_model().fit(a, c)
    pred = m.predict(b)
    print('Synthetic demo split only; not a real-world benchmark.')
    print(classification_report(d, pred, zero_division=0))
    print('Confusion matrix (legitimate, phishing):')
    print(confusion_matrix(d, pred, labels=['legitimate', 'phishing']))
