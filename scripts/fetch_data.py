"""Fetch training/evaluation data (not bundled in the repo).

- pirocheto/phishing-url (Hugging Face, CC BY 4.0): labeled URLs.
- Tranco top-1M: benign domain universe for false-positive measurement.
- OpenPhish free feed: live phishing URLs (respect feed terms).
"""
import os
import urllib.request

FILES = {
    "train.parquet": "https://huggingface.co/datasets/pirocheto/phishing-url/resolve/main/data/train.parquet",
    "test.parquet": "https://huggingface.co/datasets/pirocheto/phishing-url/resolve/main/data/test.parquet",
    "tranco.zip": "https://tranco-list.eu/top-1m.csv.zip",
    "openphish.txt": "https://openphish.com/feed.txt",
}

if __name__ == "__main__":
    os.makedirs("data", exist_ok=True)
    for name, url in FILES.items():
        dest = os.path.join("data", name)
        print("fetch", url, "->", dest)
        urllib.request.urlretrieve(url, dest)
