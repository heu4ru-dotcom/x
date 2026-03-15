"""
Verification Test for Expanded Docker Security Tools.
Tests: Sqlmap, Dirb, Searchsploit
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from core.tools import get_sqlmap, get_dirb, get_searchsploit

def test_tools():
    print("="*60)
    print("  CyberGuard-AI expanded tools verification")
    print("="*60)
    
    # 1. Searchsploit Test
    print("\n[1] Testing Searchsploit (Local Exploit Database)...")
    search = get_searchsploit()
    res_search = search.search("apache 2.4.41")
    if res_search.get('success'):
        print("[+] Searchsploit working. Findings found.")
    else:
        print(f"[-] Searchsploit failed: {res_search.get('error')}")

    # 2. Dirb Test (Help menu to verify installation)
    print("\n[2] Testing Dirb (Directory Discovery)...")
    dirb = get_dirb()
    # Run with -h to check if bin exists and is reachable
    res_dirb = dirb.run("dirb -h")
    if res_dirb.get('success'):
        print("[+] Dirb working.")
    else:
        print(f"[-] Dirb failed: {res_dirb.get('error')}")
        
    # 3. Sqlmap Test (Help menu)
    print("\n[3] Testing Sqlmap (SQL Injection)...")
    sqlmap = get_sqlmap()
    res_sql = sqlmap.run("sqlmap -h")
    if res_sql.get('success'):
        print("[+] Sqlmap working.")
    else:
        print(f"[-] Sqlmap failed: {res_sql.get('error')}")

    print("\n" + "="*60)
    print("  Tools Verification Completed")
    print("="*60)

if __name__ == "__main__":
    test_tools()
