import requests
from bs4 import BeautifulSoup
import pandas as pd
import re

############# CONFIG #############

crypto_keywords = [
    "ssl","tls","cipher","cert","certificate","crypto","cryptography",
    "encryption","rsa","ec","ecc","dh","diffie","fips","cbc","gcm",
    "hmac","hash","sha","md5","3des","rc4","pki","openssl","key","keysize"
]

nessus_base = "https://www.tenable.com/plugins/nessus/"
qualys_base = "https://www.qualys.com/research/security-alerts/"

##################################

def contains_crypto(text):
    t = text.lower()
    return any(k in t for k in crypto_keywords)

##################################
# NESSUS PLUGIN SCRAPING
##################################

nessus_plugins = []

for plugin_id in range(1, 200000):
    url = f"{nessus_base}{plugin_id}"
    response = requests.get(url)

    if response.status_code != 200:
        continue

    soup = BeautifulSoup(response.text, "html.parser")
    title_tag = soup.find("h1")

    if not title_tag:
        continue

    title = title_tag.text.strip()
    body = soup.get_text()

    if contains_crypto(body):
        nessus_plugins.append({
            "Plugin ID": plugin_id,
            "Name": title,
            "URL": url
        })
        print(f"[+] {plugin_id} — {title}")

##################################
# QUALYS QID SCRAPING
##################################

qualys_qids = []

for qid in range(1, 200000):
    url = f"https://www.qualys.com/qid/{qid}/"

    response = requests.get(url)
    if response.status_code != 200:
        continue

    soup = BeautifulSoup(response.text, "html.parser")
    page = soup.get_text()

    if not contains_crypto(page):
        continue

    title_tag = soup.find("h1")
    title = title_tag.text.strip() if title_tag else f"QID {qid}"

    qualys_qids.append({
        "QID": qid,
        "Name": title,
        "URL": url
    })
    print(f"[+] QID {qid} — {title}")

##################################
# WRITE EXCEL
##################################

writer = pd.ExcelWriter("crypto_plugins_full.xlsx", engine="openpyxl")

pd.DataFrame(nessus_plugins).to_excel(writer, sheet_name="Nessus", index=False)
pd.DataFrame(qualys_qids).to_excel(writer, sheet_name="Qualys", index=False)

writer.save()
print("\nDONE! File written: crypto_plugins_full.xlsx")