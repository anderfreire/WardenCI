"""Intentional vulnerable sample for WardenCI local testing & demo."""

import subprocess
import requests

# Synthetic Modulo-10 valid Ecuadorian ID & PII for DLP/LOPDP test
CLIENT_CEDULA = "1710034065"
CLIENT_EMAIL = "cliente.prueba@bancotest.ec"
GITHUB_TOKEN = "ghp_1234567890abcdefghij1234567890abcd"

DEBUG = True


def fetch_core_banking(url: str) -> str:
    resp = requests.get(url, verify=False, timeout=5)
    return resp.text


def get_account(user_id: str) -> str:
    query = f"SELECT * FROM accounts WHERE user_id = '{user_id}'"
    return query


def run_diag(host: str) -> None:
    subprocess.run(f"ping -c 1 {host}", shell=True, check=False)
