import os
import sys
import asyncio
import logging

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from telegram import Bot
from core.config import load_env

async def test_telegram():
    load_env()
    
    token = os.environ.get("CG_TELEGRAM_BOT_TOKEN")
    admin_id = os.environ.get("CG_TELEGRAM_ADMIN_ID")
    
    print("\n--- Telegram Connectivity Test ---")
    print(f"Token: {token[:10]}...{token[-5:] if token else 'None'}")
    print(f"Admin ID: {admin_id}")
    
    if not token or not admin_id:
        print("[ERROR] Missing credentials in .env")
        return

    bot = Bot(token=token)
    try:
        me = await bot.get_me()
        print(f"[SUCCESS] Bot Authenticated: @{me.username} ({me.id})")
        
        print(f"Sending test message to {admin_id}...")
        await bot.send_message(
            chat_id=int(admin_id),
            text="🔔 *CyberGuard-AI Test*\nTelegram 2FA connectivity is OK.",
            parse_mode="Markdown"
        )
        print("[SUCCESS] Test message sent! Check your Telegram.")
        
    except Exception as e:
        print(f"[ERROR] Telegram failed: {e}")

if __name__ == "__main__":
    asyncio.run(test_telegram())
