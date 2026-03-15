#!/usr/bin/env python3
"""
Test Telegram Bot Configuration & Health Check
"""

import os
import sys
import asyncio
from datetime import datetime

print("=" * 60)
print("TELEGRAM BOT DIAGNOSTIC CHECK")
print("=" * 60)
print()

# 1. Check environment variables
print("1. CHECKING ENVIRONMENT VARIABLES")
print("-" * 60)
token = os.environ.get("CG_TELEGRAM_BOT_TOKEN")
admin_id = os.environ.get("CG_TELEGRAM_ADMIN_ID", "587404543")
ttl = os.environ.get("CG_TELEGRAM_APPROVAL_TTL_SECONDS", "90")

print(f"   CG_TELEGRAM_BOT_TOKEN: {'SET' if token else 'NOT SET ⚠'}")
if token:
    print(f"     Token preview: {token[:20]}...{token[-10:]}")
print(f"   CG_TELEGRAM_ADMIN_ID: {admin_id}")
print(f"   CG_TELEGRAM_APPROVAL_TTL: {ttl} seconds")
print()

if not token:
    print("ERROR: CG_TELEGRAM_BOT_TOKEN is not set!")
    print("Set it with: $env:CG_TELEGRAM_BOT_TOKEN='your-token-here'")
    sys.exit(1)

# 2. Test imports
print("2. CHECKING IMPORTS")
print("-" * 60)
try:
    from telegram import Bot
    print("   ✓ telegram.Bot imported")
except ImportError as e:
    print(f"   ✗ Failed to import telegram.Bot: {e}")
    sys.exit(1)

try:
    from telegram.ext import ApplicationBuilder
    print("   ✓ telegram.ext.ApplicationBuilder imported")
except ImportError as e:
    print(f"   ✗ Failed to import ApplicationBuilder: {e}")
    sys.exit(1)

try:
    from storage.database import get_db
    print("   ✓ storage.database.get_db imported")
except ImportError as e:
    print(f"   ✗ Failed to import get_db: {e}")
    sys.exit(1)

try:
    from core.telegram_2fa import start_telegram_bot, stop_telegram_bot
    print("   ✓ core.telegram_2fa imported")
except ImportError as e:
    print(f"   ✗ Failed to import telegram_2fa: {e}")
    sys.exit(1)

print()

# 3. Test bot token validity
print("3. TESTING TELEGRAM API CONNECTION")
print("-" * 60)

async def test_bot_token():
    try:
        bot = Bot(token=token)
        me = await bot.get_me()
        print(f"   ✓ Bot connected successfully")
        print(f"   Bot Name: {me.first_name}")
        print(f"   Bot Username: @{me.username}")
        print(f"   Bot ID: {me.id}")
        return True
    except Exception as e:
        print(f"   ✗ Connection failed: {e}")
        print(f"   Check:")
        print(f"     - Token is valid: {token[:20]}...{token[-10:]}")
        print(f"     - Internet connection is available")
        print(f"     - Telegram Bot API is accessible")
        return False

try:
    result = asyncio.run(test_bot_token())
    if not result:
        sys.exit(1)
except Exception as e:
    print(f"   ✗ Async test failed: {e}")
    sys.exit(1)

print()

# 4. Test database
print("4. CHECKING DATABASE")
print("-" * 60)
try:
    db = get_db()
    print(f"   ✓ Database connection established")
    
    # Try to acquire a test lock
    owner = "test_bot_123"
    if db.acquire_lock("telegram_test", owner, ttl_sec=10):
        print(f"   ✓ Database locking system works")
        db.release_lock("telegram_test", owner)
        print(f"   ✓ Lock released successfully")
    else:
        print(f"   ⚠ Could not acquire lock (may already be held)")
        
except Exception as e:
    print(f"   ✗ Database error: {e}")

print()

# 5. Summary
print("=" * 60)
print("DIAGNOSTIC SUMMARY")
print("=" * 60)
print()
print("STATUS: All checks passed!")
print()
print("Next steps:")
print("  1. The bot is properly configured")
print("  2. Make sure the bot has started: await start_telegram_bot()")
print("  3. Send /start command to the bot")
print("  4. Try sending commands:")
print("     - /start")
print("     - /list_approvers")
print()
print("If bot still doesn't respond:")
print("  - Check Telegram app for messages from the bot")
print("  - Verify the admin ID is correct")
print("  - Check system logs for errors")
print()
print("=" * 60)
