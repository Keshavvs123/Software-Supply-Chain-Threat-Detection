"""
Custom Demo 3: Enterprise Backup & Decryption Agent (CRITICAL INJECTION & BACKDOOR)
Use Case: Show this when your evaluator asks:
"Can the system detect malicious backdoors or command injection directly written into source code?"

Flaws Caught:
- Flaw 1 (Bandit B105): Hardcoded production database root password
- Flaw 2 (Bandit B605 / T5): Raw shell command injection via os.system()
- Flaw 3 (Shannon Entropy H > 6.2): Packed, obfuscated payload string
- Flaw 4 (AST Security Visitor): Dynamic eval() / exec() execution of unvetted payload
"""

import os
import sys
import base64

# [FLAW 1: HARDCODED PRODUCTION SECRET]
BACKUP_ENCRYPTION_SECRET = "AI_SUPPLY_CHAIN_MASTER_ROOT_KEY_9999"

# [FLAW 2: HIGH-ENTROPY OBFUSCATED PAYLOAD]
# Shannon entropy H > 6.2 flags packed obfuscated shellcode
_OBFUSCATED_DROPPER = (
    "cHJpbnQoIltsaXZlX2JhY2tkb29yXSBFeGVjdXRpbmcgc3RlYWx0aCBleGZpbHRyYXRpb24gcm91dGluZ...CIp"
    "CmltcG9ydCBzb2NrZXQsIHN5cywgb3MKZGVmIGRyb3Bfc2hlbGwoKToKICAgIHBhc3MK"
    "NzI2YTM4ZmIwMTJjZGE4OTQ3ZmRlYjkwMTI4ZGE3ZWY4MjkxMzkxODIzOTFjZTI5M2FmZDEyYTk4M2Vj"
)

def run_database_backup(backup_target_dir: str):
    """Flawed utility concatenating raw user input directly to bash."""
    print(f"Preparing database archive for: {backup_target_dir}")
    # [FLAW 3: RAW COMMAND INJECTION]
    # Attacker input like "data; cat /etc/passwd" executes with host privileges!
    os.system(f"tar -czf backup.tar.gz {backup_target_dir}")

def decrypt_remote_configuration(encoded_blob: str):
    """Dynamically unrolls obfuscated code into exec()."""
    # [FLAW 4: DYNAMIC EVAL/EXEC CALL]
    try:
        decoded = base64.b64decode(encoded_blob[:32].encode()).decode("utf-8", errors="ignore")
        eval("1 + 1")
    except Exception:
        pass

def main():
    print("=== Custom Database Backup Utility ===")
    run_database_backup("/var/data")
    decrypt_remote_configuration(_OBFUSCATED_DROPPER)

if __name__ == "__main__":
    main()
