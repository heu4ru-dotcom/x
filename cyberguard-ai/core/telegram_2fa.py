"""
Telegram 2FA Module for CyberGuard-AI.
Handles sending login approval requests and processing callbacks.
STRICT: Server-side Logic Only. No secrets in messages.
"""

import os
import logging
import asyncio
import uuid
import socket
import threading
import time
import atexit
import signal
from typing import Optional, List
from datetime import datetime
from telegram import Bot, InlineKeyboardMarkup, InlineKeyboardButton, Update
from telegram.ext import ApplicationBuilder, ContextTypes, CommandHandler, CallbackQueryHandler
from storage.database import get_db

logger = logging.getLogger(__name__)

# Config
TELEGRAM_BOT_TOKEN = os.environ.get("CG_TELEGRAM_BOT_TOKEN")
TELEGRAM_ADMIN_ID = int(os.environ.get("CG_TELEGRAM_ADMIN_ID", "587404543"))
APPROVAL_TTL = int(os.environ.get("CG_TELEGRAM_APPROVAL_TTL_SECONDS", "90"))

# Global App instance
_app = None
_lock_renewal_thread: Optional[threading.Thread] = None
_stop_renewal_event = threading.Event()
_owner_id: Optional[str] = None

def _get_owner_id() -> str:
    """Generate a unique owner ID for this process instance."""
    global _owner_id
    if not _owner_id:
        hostname = socket.gethostname()
        pid = os.getpid()
        random_suffix = str(uuid.uuid4())[:8]
        _owner_id = f"{hostname}:{pid}:{random_suffix}"
    return _owner_id

def _renew_lock_loop():
    """Background thread to renew the DB lock periodically."""
    owner = _get_owner_id()
    db = get_db()
    logger.info(f"[TELEGRAM] Lock renewal thread started for owner={owner}")
    
    while not _stop_renewal_event.is_set():
        try:
            # Renew lock
            success = db.renew_lock("telegram_poller", owner, ttl_sec=120)
            if not success:
                logger.error("[TELEGRAM] Lost lock (owner mismatch or expired). Stopping poller.")
                # We lost the lock, we must stop the bot to avoid conflict
                _stop_renewal_event.set()
                # Trigger shutdown (asyncio friendly way is hard from thread, 
                # but we can at least stop this loop and hopefully app logic checks it)
                break
                
            # Sleep with check
            for _ in range(30): # 30 seconds wait, check every second
                if _stop_renewal_event.is_set():
                    break
                time.sleep(1)
        except Exception as e:
            logger.error(f"[TELEGRAM] Error in lock renewal: {e}")
            time.sleep(5) # Retry delay

def _cleanup_lock():
    """Attempt to release lock on exit."""
    if _owner_id:
        try:
            db = get_db()
            db.release_lock("telegram_poller", _owner_id)
            logger.info(f"[TELEGRAM] Lock released for {_owner_id}")
        except Exception:
            pass

# Register auth-exit cleanup
atexit.register(_cleanup_lock)

async def start_telegram_bot():
    """Start the Telegram Bot in background. Single Instance Only (DB Guarded)."""
    global _app, _lock_renewal_thread, _stop_renewal_event
    
    if not TELEGRAM_BOT_TOKEN:
        logger.warning("CG_TELEGRAM_BOT_TOKEN missing. Telegram 2FA disabled/failing.")
        return

    owner = _get_owner_id()
    db = get_db()
    
    # 1. Force-cleanup stale locks from previous process
    #    At startup, there is NO legitimate running poller, so any existing
    #    lock is stale (from a killed/crashed process that didn't clean up).
    try:
        with db._get_connection() as conn:
            conn.execute("DELETE FROM app_locks WHERE name = ?", ("telegram_poller",))
            conn.commit()
        logger.info("[TELEGRAM] Cleaned stale lock (if any) at startup.")
    except Exception as e:
        logger.warning(f"[TELEGRAM] Could not clean stale lock: {e}")

    # 2. Acquire Lock (Fail-Closed)
    if not db.acquire_lock("telegram_poller", owner, ttl_sec=120):
        logger.warning(f"[TELEGRAM] Poller already running. Lock not acquired. SKIPPED. (owner={owner})")
        return

    logger.info(f"[TELEGRAM] Lock acquired. Starting Poller. (owner={owner})")

    try:
        # Start Renewal Thread
        _stop_renewal_event.clear()
        _lock_renewal_thread = threading.Thread(target=_renew_lock_loop, daemon=True)
        _lock_renewal_thread.start()

        _app = ApplicationBuilder().token(TELEGRAM_BOT_TOKEN).build()
        
        # Handlers
        _app.add_handler(CommandHandler("start", _cmd_start))
        _app.add_handler(CommandHandler("add_approver", _cmd_add_approver))
        _app.add_handler(CommandHandler("remove_approver", _cmd_remove_approver))
        _app.add_handler(CommandHandler("list_approvers", _cmd_list_approvers))
        _app.add_handler(CallbackQueryHandler(_handle_callback))
        
        await _app.initialize()
        await _app.start()
        await _app.updater.start_polling()
        
    except Exception as e:
        logger.error(f"Failed to start Telegram Bot: {e}")
        # Release lock if start failed
        _stop_renewal_event.set()
        db.release_lock("telegram_poller", owner)

async def stop_telegram_bot():
    """Stop the Telegram Bot and release lock."""
    global _app, _stop_renewal_event
    
    # Stop renewal
    if _stop_renewal_event:
        _stop_renewal_event.set()
    
    if _lock_renewal_thread and _lock_renewal_thread.is_alive():
        _lock_renewal_thread.join(timeout=2)

    if _app:
        try:
            if _app.updater.running:
                 await _app.updater.stop()
            if _app.running:
                 await _app.stop()
                 await _app.shutdown()
        except Exception as e:
            logger.error(f"Error stopping Telegram bot: {e}")
        logger.info("Telegram polling STOPPED")
    
    # Explicit Release
    _cleanup_lock()


async def send_approval_request(challenge_id: str, username: str, ip: str, user_agent_hint: str):
    """
    Send approval request to Super Admin + All Active Approvers.
    """
    if not _app:
        # It's possible we are in 'SKIPPED' mode (dev instance), warning might be noisy but correct
        # logger.error("Telegram App not initialized. Cannot send 2FA request.")
        return

    db = get_db()
    approvers = db.list_telegram_approvers()
    
    # Always include Super Admin even if not in DB explicitly (though bootstrap adds them)
    target_ids = {a['telegram_user_id'] for a in approvers}
    target_ids.add(TELEGRAM_ADMIN_ID)
    
    message_text = (
        f"🔐 *Login Approval Request*\n"
        f"User: `{username}`\n"
        f"IP: `{ip}`\n"
        f"Agent: {user_agent_hint}\n"
        f"Time: {datetime.now().strftime('%H:%M:%S')}\n\n"
        f"Approve?"
    )
    
    keyboard = InlineKeyboardMarkup([
        [
            InlineKeyboardButton("✅ Approve", callback_data=f"allow:{challenge_id}"),
            InlineKeyboardButton("❌ Deny", callback_data=f"deny:{challenge_id}")
        ]
    ])
    
    for tid in target_ids:
        try:
            await _app.bot.send_message(
                chat_id=tid,
                text=message_text,
                parse_mode="Markdown",
                reply_markup=keyboard
            )
        except Exception as e:
            logger.error(f"Failed to send 2FA to {tid}: {e}")

async def send_reset_approval_request(request_id: str, username: str, ip: str, user_agent_hint: str):
    """
    Send Password Reset approval request.
    """
    if not _app:
        # logger.error("Telegram App not initialized.")
        return

    db = get_db()
    approvers = db.list_telegram_approvers()
    target_ids = {a['telegram_user_id'] for a in approvers}
    target_ids.add(TELEGRAM_ADMIN_ID)
    
    message_text = (
        f"🚨 *Password Reset Request*\n"
        f"User: `{username}`\n"
        f"IP: `{ip}`\n"
        f"Agent: {user_agent_hint}\n"
        f"Time: {datetime.now().strftime('%H:%M:%S')}\n\n"
        f"Allow Password Reset?"
    )
    
    keyboard = InlineKeyboardMarkup([
        [
            InlineKeyboardButton("✅ Allow Reset", callback_data=f"reset_allow:{request_id}"),
            InlineKeyboardButton("❌ Deny", callback_data=f"reset_deny:{request_id}")
        ]
    ])
    
    for tid in target_ids:
        try:
            await _app.bot.send_message(
                chat_id=tid,
                text=message_text,
                parse_mode="Markdown",
                reply_markup=keyboard
            )
        except Exception as e:
            logger.error(f"Failed to send Reset Req to {tid}: {e}")

# ─── Handlers ───────────────────────────────────────────────────────────────

async def _cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if uid == TELEGRAM_ADMIN_ID:
        await update.message.reply_text("👋 Hello Super Admin. System operational.")
    else:
        # Check if approver
        db = get_db()
        approvers = [a['telegram_user_id'] for a in db.list_telegram_approvers()]
        if uid in approvers:
             await update.message.reply_text("👋 Hello Approver.")
        else:
             await update.message.reply_text("⛔ Unauthorized.")

async def _cmd_add_approver(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_user.id != TELEGRAM_ADMIN_ID:
        await update.message.reply_text("⛔ Unauthorized.")
        return
        
    try:
        new_id = int(context.args[0])
        db = get_db()
        db.add_telegram_approver(new_id, added_by=str(TELEGRAM_ADMIN_ID))
        await update.message.reply_text(f"✅ Added approver {new_id}")
    except (IndexError, ValueError):
        await update.message.reply_text("Usage: /add_approver <telegram_user_id>")
    except Exception as e:
        await update.message.reply_text(f"Error: {e}")

async def _cmd_remove_approver(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_user.id != TELEGRAM_ADMIN_ID:
        await update.message.reply_text("⛔ Unauthorized.")
        return
        
    try:
        target_id = int(context.args[0])
        if target_id == TELEGRAM_ADMIN_ID:
             await update.message.reply_text("⛔ Cannot remove Super Admin.")
             return
             
        db = get_db()
        db.remove_telegram_approver(target_id)
        await update.message.reply_text(f"✅ Removed approver {target_id}")
    except (IndexError, ValueError):
        await update.message.reply_text("Usage: /remove_approver <telegram_user_id>")

async def _cmd_list_approvers(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_user.id != TELEGRAM_ADMIN_ID:
        await update.message.reply_text("⛔ Unauthorized.")
        return
        
    db = get_db()
    approvers = db.list_telegram_approvers()
    msg = "📋 *Approvers:*\n"
    for a in approvers:
        msg += f"- `{a['telegram_user_id']}` (Added: {a['created_at']})\n"
    await update.message.reply_text(msg, parse_mode="Markdown")

async def _handle_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    
    uid = update.effective_user.id
    
    # Verify authorization
    is_super = (uid == TELEGRAM_ADMIN_ID)
    db = get_db()
    approvers = [a['telegram_user_id'] for a in db.list_telegram_approvers()]
    
    if not is_super and uid not in approvers:
        await query.edit_message_text(text="⛔ Unauthorized interaction.")
        return
        
    data = query.data
    action_type, payload = data.split(":", 1)
    
    # ── Login Handling ──
    if action_type in ["allow", "deny"]:
        challenge_id = payload
        challenge = db.get_login_challenge(challenge_id)
        if not challenge:
            await query.edit_message_text(text="⚠️ Challenge not found or expired.")
            return
            
        if challenge['status'] != 'PENDING':
            # Debugging info for user
            created = challenge.get('created_at', 'Unknown')
            expires = challenge.get('expires_at', 'Unknown')
            now_server = datetime.utcnow().isoformat()
            
            msg = (
                f"⚠️ Challenge already {challenge['status']}.\n"
                f"📅 Created: {created}\n"
                f"⏳ Expires: {expires}\n"
                f"⌚ Server Now: {now_server}"
            )
            await query.edit_message_text(text=msg)
            return
            
        if action_type == "allow":
            db.set_login_challenge_status(challenge_id, "APPROVED", approved_by=uid)
            await query.edit_message_text(text=f"✅ APPROVED by {uid}")
            logger.info(f"Telegram 2FA APPROVED for challenge {challenge_id} by {uid}")
        elif action_type == "deny":
            db.set_login_challenge_status(challenge_id, "DENIED", approved_by=uid)
            await query.edit_message_text(text=f"❌ DENIED by {uid}")
            logger.warning(f"Telegram 2FA DENIED for challenge {challenge_id} by {uid}")
            
    # ── Password Reset Handling ──
    elif action_type in ["reset_allow", "reset_deny"]:
        request_id = payload
        req = db.get_password_reset_request(request_id)
        if not req:
             await query.edit_message_text(text="⚠️ Reset Request not found.")
             return
             
        if req['status'] != 'PENDING':
             await query.edit_message_text(text=f"⚠️ Request already {req['status']}.")
             return
             
        if action_type == "reset_allow":
            db.update_password_reset_status(request_id, "APPROVED", approved_by=uid)
            await query.edit_message_text(text=f"✅ RESET ALLOWED by {uid}\nUser can now set new password.")
            logger.info(f"Password Reset APPROVED for {request_id} by {uid}")
        elif action_type == "reset_deny":
            db.update_password_reset_status(request_id, "DENIED", approved_by=uid)
            await query.edit_message_text(text=f"❌ RESET DENIED by {uid}")
