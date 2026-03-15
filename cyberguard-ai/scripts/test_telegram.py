import os
import asyncio
from telegram import Bot
from dotenv import load_dotenv

load_dotenv()

TOKEN = os.environ.get("CG_TELEGRAM_BOT_TOKEN")
ADMIN_ID = os.environ.get("CG_TELEGRAM_ADMIN_ID")

async def test():
    if not TOKEN:
        print("Error: CG_TELEGRAM_BOT_TOKEN not found in .env")
        return
        
    print(f"Token found: {TOKEN[:5]}...{TOKEN[-5:]}")
    print(f"Admin ID: {ADMIN_ID}")
    
    bot = Bot(token=TOKEN)
    try:
        me = await bot.get_me()
        print(f"Bot info: @{me.username} (ID: {me.id})")
        
        if ADMIN_ID:
            print(f"Attempting to send test message to {ADMIN_ID}...")
            await bot.send_message(chat_id=ADMIN_ID, text="🤖 Test message from CyberGuard-AI diagnosis script.")
            print("✅ Message sent successfully!")
        else:
            print("⚠️ No Admin ID to send message to.")
            
    except Exception as e:
        print(f"[ERROR] {e}")

if __name__ == "__main__":
    try:
        asyncio.run(test())
    except Exception as e:
        print(f"[FATAL] Script crash: {e}")
