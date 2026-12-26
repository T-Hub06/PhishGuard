import argparse
import os 
import sys
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, roc_auc_score
)
from sklearn.model_selection import GroupShuffleSplit
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from phishguard.features import extract_features, FEATURE_NAMES
from scripts.train_model import build_dataset, hostname_of

MODEL_PATH = 'model/phishing_model.pkl'
THRESHOLD = 0.5

MANUAL_URLS = [
    ("https://google.com", 0),
    ("https://github.com", 0),
    ("https://stackoverflow.com/questions/tagged/apache-camel", 0),
    ("https://en.wikipedia.org/wiki/Constitution_of_Carthage", 0),
    ("https://www.python.org/downloads/", 0),
    ("https://scikit-learn.org/stable/", 0),
    ("https://pandas.pydata.org/docs/", 0),
    ("https://fastapi.tiangolo.com/", 0),
    ("https://streamlit.io/", 0),
    ("https://www.kaggle.com/", 0),
    ("https://www.mozilla.org/", 0),
    ("https://www.coursera.org/", 0),
    ("https://www.khanacademy.org/", 0),
    ("https://www.ox.ac.uk/", 0),
    ("https://www.iitd.ac.in/", 0),
    ("https://www.geu.ac.in/", 0),
    ("https://www.india.gov.in/", 0),
    ("https://www.gov.uk/", 0),
    ("https://www.nasa.gov/", 0),
    ("https://www.who.int/", 0),
    ("https://www.thehindu.com/", 0),
    ("https://www.bbc.co.uk/news", 0),
    ("https://www.flipkart.com/", 0),
    ("https://www.irctc.co.in/", 0),
    ("https://www.hdfcbank.com/", 0),
    ("https://www.sbi.co.in/", 0),
    ("https://www.icicibank.com/", 0),
    ("https://accounts.google.com/signin", 0),
    ("https://login.microsoftonline.com/", 0),
    ("https://secure.bankofamerica.com/login/sign-in/signOnV2Screen.go", 0),
    ("https://signin.ebay.com/", 0),
    ("https://www.paypal.com/signin", 0),
    ("https://krelthis.cfd/LoginID", 1),
    ("https://christyoung424.wixsite.com/optzsszzsss", 1),
    ("http://djtool-for-spotify.com/", 1),
    ("http://123.11.200.219:55499/bin.sh", 1),
    ("http://hilarious-malasada-977b46.netlify.app/", 1),
    ("http://tiktok-wholesale.shop/", 1),
    ("http://www.us-ledgerlive.com/", 1),
    ("https://onilne-personaas.online/index.php", 1),
    ("https://whietlianecuador--ecuadorsurgee.replit.app/", 1),
    ("https://tepco-jalock.com/app?tid=1792829518210", 1),
    ("https://8862cf06.711php-ph.net/de126c2e", 1),
    ("https://webmail-security-center--webbzw.replit.app/", 1),
    ("https://suite-trazor-en.github.io/", 1),
    ("http://bteeee.weebly.com/", 1),
    ("https://uqpplolldlogiin.godaddysites.com/", 1),
    ("http://allegrolokalnie.massivefab105.cfd/gctgsja", 1),
    ("https://xmbxmplananbxmzmznzbzzbna.duckdns.org/", 1),
    ("https://resgatedepontos-bradesco.click/", 1),
    ("https://bradesco.seguranca-empresa.click/", 1),
    ("https://bradesco.ne12topaz.digital/", 1),
    ("https://bradesco.pjatualizacaosegura.pro/", 1),
    ("https://appsegurocorporatepj.com/", 1),
    ("http://dappsmultiverse.vercel.app/", 1),
    ("http://ee-recover-account.web.app/", 1),
    ("http://santanderclientesecure.com/", 1),
    ("http://download.ebaymerchant.shop/", 1),
    ("http://business.activity-command-office.com/102276431780365/", 1),
    ("https://telesavers.co.za/MsulPihM76.bin", 1),
    ("https://rgrowtopia.com/tmp/WDS.exe", 1),
    ("http://2.haory.cn:8988/143/cs.exe", 1),
    ("https://electrum-usdt.com/download/", 1),
    ("http://42.57.25.165:59132/bin.sh", 1),
    ("http://paypal.evil.com/login", 1),
    ("https://hilarious-malasada-977b46.netlify.app/", 1),
    ("http://123.11.200.219:55499/bin.sh", 1),
    ("https://www.icicibank.com/", 0),
]

def show_metrics(title, y_true, y_pred, y_score=None):
    print(f"\n{title}")
    print("-" * len(title))
    print(f"Samples   : {len(y_true)}  (legitimate={int((np.array(y_true) == 0).sum())}, phishing={int((np.array(y_true) == 1).sum())})")
    print(f"Accuracy  : {accuracy_score(y_true, y_pred):.2%}")
    print(f"Precision : {precision_score(y_true, y_pred, zero_division=0):.2%}")
    print(f"Recall    : {recall_score(y_true, y_pred, zero_division=0):.2%}")
    print(f"F1 score  : {f1_score(y_true, y_pred, zero_division=0):.2%}")
    if y_score is not None and len(set(y_true)) == 2:
        print(f"ROC-AUC   : {roc_auc_score(y_true, y_score):.4f}")
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    print(f"Confusion : TN={tn}  FP={fp}  FN={fn}  TP={tp}")
    if (tn + fp) > 0:
        print(f"False positive rate : {fp / (tn + fp):.2%}")
    if (fn + tp) > 0:
        print(f"False negative rate : {fn / (fn + tp):.2%}")

def heldout_evaluation(model, full_urls):
    df = build_dataset(full_urls=full_urls)
    X, y, groups = df[FEATURE_NAMES], df['label'], df['host']
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    _, test_idx = next(splitter.split(X, y, groups))
    X_test, y_test = X.iloc[test_idx], y.iloc[test_idx]
    proba = model.predict_proba(X_test)[:, 1]
    pred = (proba >= THRESHOLD).astype(int)
    show_metrics("HELD-OUT TEST SET (host-grouped split, never seen in training)", y_test, pred, proba)

def ml_row(url):
    return pd.DataFrame([extract_features(hostname_of(url))])[FEATURE_NAMES]

def manual_evaluation(model):
    urls = [u for u, _ in MANUAL_URLS]
    labels = [l for _, l in MANUAL_URLS]
    model.predict_proba(ml_row(urls[0]))
    probas, times = [], []
    for url in urls:
        start = time.perf_counter()
        p = float(model.predict_proba(ml_row(url))[0][1])
        times.append((time.perf_counter() - start) * 1000)
        probas.append(p)

    preds = [1 if p >= THRESHOLD else 0 for p in probas]
    show_metrics("MANUAL URL LIST (ML model only)", labels, preds, probas)

    print("\nMisclassified URLs:")
    wrong = [(u, l, p) for u, l, p in zip(urls, labels, probas) if (p >= THRESHOLD) != bool(l)]
    if not wrong:
        print("  none")
    for u, l, p in wrong:
        kind = "missed phishing" if l == 1 else "false alarm"
        print(f"  [{kind}] p(phish)={p:.2f}  {u}")

    print("\nML inference time per URL (feature extraction + prediction):")
    print(f"  Average: {np.mean(times):.1f} ms | Median: {np.median(times):.1f} ms | Min: {min(times):.1f} ms | Max: {max(times):.1f} ms")

    counts = pd.Series(labels).value_counts()
    if counts.min() < 30:
        print(f"\nNote: smallest class has only {counts.min()} samples, so these percentages are not statistically reliable.")

def pipeline_evaluation(model):
    from phishguard.risk_engine import evaluate_url
    urls = [u for u, _ in MANUAL_URLS]
    labels = [l for _, l in MANUAL_URLS]
    scores, tiers, times = [], [], []
    for i, url in enumerate(urls, 1):
        ml_prob = float(model.predict_proba(ml_row(url))[0][1])
        start = time.perf_counter()
        res = evaluate_url(url, ml_prob)
        times.append((time.perf_counter() - start) * 1000)
        scores.append(res['risk_score'])
        tiers.append(res['tier'])
        print(f"  [{i}/{len(urls)}] {res['risk_score']:5.1f}  {res['tier']:<8}  {url[:70]}")

    preds = [0 if t == 'safe' else 1 for t in tiers]
    show_metrics("FULL PIPELINE (ML + live forensics, Caution/Phishing counted as flagged)", labels, preds, scores)
    print("\nFull scan time per URL (network dependent):")
    print(f"  Average: {np.mean(times) / 1000:.2f} s | Median: {np.median(times) / 1000:.2f} s | Max: {max(times) / 1000:.2f} s")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--full-urls', action='store_true')
    parser.add_argument('--skip-heldout', action='store_true')
    parser.add_argument('--pipeline', action='store_true')
    args = parser.parse_args()

    model = joblib.load(MODEL_PATH)

    if not args.skip_heldout:
        heldout_evaluation(model, args.full_urls)
    manual_evaluation(model)
    if args.pipeline:
        pipeline_evaluation(model)

if __name__ == '__main__':
    main()