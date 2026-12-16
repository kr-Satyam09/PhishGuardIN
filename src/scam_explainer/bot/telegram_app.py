import logging
import re
import tempfile
from pathlib import Path

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    ApplicationBuilder,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from scam_explainer.config import settings
from scam_explainer.pipeline.analytics import (
    build_family_share_warning,
    compute_bot_stats,
    format_stats_message,
)
from scam_explainer.pipeline.guardrails import (
    SlidingWindowRateLimiter,
    format_rate_limit_message,
    get_wav_duration_seconds,
    validate_audio_limits,
    validate_image_size,
    validate_text_input,
)
from scam_explainer.pipeline.orchestrator import ScamPipeline
from scam_explainer.pipeline.phone_check import check_phone_number, record_phone_report
from scam_explainer.pipeline.tts import synthesize_voice_note
from scam_explainer.schemas import AnalysisResult, RiskLevel, ScamCategory

logging.basicConfig(
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    level=logging.INFO,
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)

pipeline = ScamPipeline()
_FAMILY_SHARE_CACHE: dict[int, str] = {}
_MAX_SHARE_CACHE = 200

rate_limiter = SlidingWindowRateLimiter(
    max_requests=settings.rate_limit_max_requests,
    window_seconds=settings.rate_limit_window_seconds,
)


def _sanitize_for_tts(text: str, lang: str) -> str:
    """Strips symbols/markdown that can cause edge-tts to return empty audio."""
    cleaned = text.strip()
    if lang == "en":
        cleaned = cleaned.replace("₹", "rupees ")
    elif lang == "hi":
        cleaned = cleaned.replace("₹", "रुपये ")
    else:
        cleaned = cleaned.replace("₹", "Rs ")
    cleaned = re.sub(r"[*_`#<>|~]", "", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


async def _enforce_rate_limit(update: Update) -> bool:
    """Returns True if allowed, or replies with a cooldown notice and returns False."""
    if update.message is None or update.effective_user is None:
        return False
    user_id = update.effective_user.id
    if user_id in settings.admin_id_set:
        return True
    res = rate_limiter.check(user_id)
    if not res.allowed:
        await update.message.reply_text(
            format_rate_limit_message(
                res.retry_after_seconds,
                settings.rate_limit_max_requests,
                settings.rate_limit_window_seconds,
            )
        )
        return False
    return True


CHAKSHU_URL = "https://sancharsaathi.gov.in/sfc/"
CYBERCRIME_URL = "https://cybercrime.gov.in/"
EMIGRATE_URL = "https://emigrate.gov.in/"

LANG_KEYBOARD = InlineKeyboardMarkup(
    [
        [
            InlineKeyboardButton("English (India)", callback_data="lang:en"),
            InlineKeyboardButton("हिंदी (Hindi)", callback_data="lang:hi"),
        ],
        [
            InlineKeyboardButton("मराठी (Marathi)", callback_data="lang:mr"),
            InlineKeyboardButton("বাংলা (Bengali)", callback_data="lang:bn"),
        ],
        [
            InlineKeyboardButton("தமிழ் (Tamil)", callback_data="lang:ta"),
            InlineKeyboardButton("తెలుగు (Telugu)", callback_data="lang:te"),
        ],
        [
            InlineKeyboardButton("ગુજરાતી (Gujarati)", callback_data="lang:gu"),
            InlineKeyboardButton("ಕನ್ನಡ (Kannada)", callback_data="lang:kn"),
        ],
    ]
)

LANG_CONFIRMATIONS: dict[str, str] = {
    "en": (
        "✅ Language set to Indian English.\n\n"
        "How to check anything:\n"
        "• Forward or paste any SMS, WhatsApp text, or link\n"
        "• Send a screenshot or UPI QR code photo\n"
        "• Forward a suspicious voice note or call clip\n"
        "• Use /checknumber +91... to check unknown callers"
    ),
    "hi": (
        "✅ भाषा हिंदी चुनी गई है।\n\n"
        "जांचने के लिए भेजें:\n"
        "• कोई भी संदिग्ध SMS, WhatsApp संदेश या लिंक\n"
        "• कोई भी स्क्रीनशॉट या UPI QR कोड फोटो\n"
        "• कोई भी संदिग्ध वॉइस नोट या कॉल रिकॉर्डिंग"
    ),
    "mr": "✅ भाषा मराठी निवडली आहे. तपासण्यासाठी कोणताही संदेश, लिंक, QR फोटो किंवा व्हॉइस नोट पाठवा.",
    "bn": "✅ বাংলা ভাষা নির্বাচন করা হয়েছে। যাচাই করতে যেকোনো বার্তা, লিঙ্ক, QR ছবি বা ভয়েস নোট পাঠান।",
    "ta": "✅ தமிழ் மொழி தேர்ந்தெடுக்கப்பட்டது. சரிபார்க்க செய்தி, இணைப்பு, QR படம் அல்லது குரல் பதிவை அனுப்பவும்.",
    "te": "✅ తెలుగు భాష ఎంపిక చేయబడింది. తనిఖీ చేయడానికి సందేశం, లింక్, QR ఫోటో లేదా వాయిస్ నోట్ పంపండి.",
    "gu": "✅ ગુજરાતી ભાષા પસંદ કરવામાં આવી છે. તપાસવા માટે સંદેશ, લિંક, QR ફોટો અથવા વૉઇસ નોટ મોકલો.",
    "kn": "✅ ಕನ್ನಡ ಭಾಷೆಯನ್ನು ಆಯ್ಕೆ ಮಾಡಲಾಗಿದೆ. ಪರಿಶೀಲಿಸಲು ಸಂದೇಶ, ಲಿಂಕ್, QR ಫೋಟೋ ಅಥವಾ ವಾಯ್ಸ್ ನೋಟ್ ಕಳುಹಿಸಿ.",
}


def _reporting_row() -> list[InlineKeyboardButton]:
    return [
        InlineKeyboardButton("🚨 Report on Chakshu", url=CHAKSHU_URL),
        InlineKeyboardButton("🛡️ cybercrime.gov.in", url=CYBERCRIME_URL),
    ]


def _action_keyboard(result: AnalysisResult) -> InlineKeyboardMarkup | None:
    rows: list[list[InlineKeyboardButton]] = []
    if result.log_id is not None:
        rows.append(
            [
                InlineKeyboardButton("👍 Helpful", callback_data=f"fb:{result.log_id}:1"),
                InlineKeyboardButton("👎 Wrong / Not helpful", callback_data=f"fb:{result.log_id}:0"),
            ]
        )

    if result.category == ScamCategory.JOB_TRAFFICKING_SCAM:
        rows.append([InlineKeyboardButton("🌐 Verify Agent on eMigrate", url=EMIGRATE_URL)])

    if result.risk_level == RiskLevel.HIGH:
        rows.append(_reporting_row())
        share_text = build_family_share_warning(
            explanation_local=result.explanation_local,
            explanation_en=getattr(result, "explanation_en", None),
            lang=getattr(result, "language", getattr(result, "lang", "en")),
        )
        scan_id = getattr(result, "log_id", getattr(result, "scan_id", None))
        if scan_id is not None:
            if len(_FAMILY_SHARE_CACHE) >= _MAX_SHARE_CACHE:
                _FAMILY_SHARE_CACHE.pop(next(iter(_FAMILY_SHARE_CACHE)))
            _FAMILY_SHARE_CACHE[scan_id] = share_text
            rows.append(
                [InlineKeyboardButton("📢 Share Warning with Family", callback_data=f"share:{scan_id}")]
            )
    return InlineKeyboardMarkup(rows) if rows else None


def _correction_keyboard(log_id: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("✅ Actually Safe", callback_data=f"corr:{log_id}:safe"),
                InlineKeyboardButton("🚨 Actually a Scam", callback_data=f"corr:{log_id}:scam"),
            ]
        ]
    )


async def _send_result(update: Update, result: AnalysisResult) -> None:
    assert update.message is not None
    score_pct = int(result.final_score * 100)

    if result.language == "en":
        body = f"🔊 {result.explanation_local}"
    else:
        body = f"🔊 {result.explanation_local}\n\n🇬🇧 {result.explanation_en}"

    helpline_footer = ""
    if result.category == ScamCategory.JOB_TRAFFICKING_SCAM:
        helpline_footer = (
            "\n\n🛂 Verify overseas recruiting agents on emigrate.gov.in | MEA Helpline: 1800-11-3090 (WhatsApp: +91-74283-21144)\n"
            "🆘 Minor (<18) targeted? Call 1098 (Child Helpline) | Women Helpline: 181 | Cyber Helpline: 1930"
        )
    elif result.risk_level == RiskLevel.HIGH:
        helpline_footer = (
            "\n\n📞 Lost money or shared an OTP? Call National Cyber Helpline 1930 immediately"
        )

    reply_text = (
        f"{result.badge}\n"
        f"Risk Score: {score_pct}% | Category: {result.category.value}\n\n"
        f"{body}{helpline_footer}"
    )

    await update.message.reply_text(
        reply_text,
        reply_markup=_action_keyboard(result),
    )

    tts_text = _sanitize_for_tts(result.explanation_local, result.language)
    if not tts_text:
        return

    try:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ogg_path = Path(tmp_dir) / "warning.ogg"
            await synthesize_voice_note(tts_text, ogg_path, lang=result.language)
            if ogg_path.exists() and ogg_path.stat().st_size > 0:
                with ogg_path.open("rb") as voice_file:
                    await update.message.reply_voice(voice=voice_file)
    except Exception:
        logger.warning(
            "Voice note synthesis failed for lang=%s; text verdict delivered cleanly.",
            result.language,
            exc_info=True,
        )


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    assert update.message is not None and update.effective_user is not None
    current_lang = pipeline.get_user_language(update.effective_user.id)
    await update.message.reply_text(
        "🛡️ Welcome to PhishGuardIN!\n"
        "Check suspicious messages before paying, clicking links, or sharing OTPs.\n\n"
        "How to use:\n"
        "1️⃣ Paste or forward any suspicious SMS, WhatsApp text, or link.\n"
        "2️⃣ Send a screenshot or UPI QR code photo.\n"
        "3️⃣ Forward a suspicious voice note or call recording.\n"
        "4️⃣ Check an unknown caller with /checknumber +855...\n\n"
        f"Current language: `{current_lang}` — choose your preferred language below (or use /language anytime):",
        parse_mode="Markdown",
        reply_markup=LANG_KEYBOARD,
    )


async def language_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    assert update.message is not None
    await update.message.reply_text(
        "Choose your preferred explanation & voice-note language:",
        reply_markup=LANG_KEYBOARD,
    )


async def handle_language_choice(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if query is None or not query.data or update.effective_user is None:
        return
    await query.answer()

    lang_code = query.data.split(":")[1]
    pipeline.set_user_language(update.effective_user.id, lang_code)
    msg = LANG_CONFIRMATIONS.get(lang_code, LANG_CONFIRMATIONS["en"])
    await query.edit_message_text(msg)


async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    assert update.message is not None and update.message.text is not None and update.effective_user is not None
    if not await _enforce_rate_limit(update):
        return
    text_err = validate_text_input(update.message.text or "", max_chars=settings.max_text_chars)
    if text_err:
        await update.message.reply_text(text_err)
        return

    lang = pipeline.get_user_language(update.effective_user.id)
    status_msg = await update.message.reply_text("Checking message... please wait 2-3 seconds.")
    try:
        result = await pipeline.analyze_text(update.message.text, lang=lang)
        await _send_result(update, result)
        await status_msg.delete()
    except Exception:
        logger.exception("Error processing text message")
        await status_msg.edit_text(
            "Sorry, something went wrong while analyzing this message. Please try again in a moment."
        )


async def handle_photo(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    assert update.message is not None and update.message.photo and update.effective_user is not None
    if not await _enforce_rate_limit(update):
        return
    photo = update.message.photo[-1]
    img_err = validate_image_size(photo.file_size, max_mb=settings.max_image_mb)
    if img_err:
        await update.message.reply_text(img_err)
        return
    lang = pipeline.get_user_language(update.effective_user.id)
    status_msg = await update.message.reply_text("Reading screenshot... please wait.")
    try:
        largest_photo = update.message.photo[-1]
        tg_file = await largest_photo.get_file()
        image_bytes = bytes(await tg_file.download_as_bytearray())

        result = await pipeline.analyze_screenshot(
            image_bytes, lang=lang, caption=update.message.caption or ""
        )
        await _send_result(update, result)
        await status_msg.delete()
    except ValueError as ve:
        await status_msg.edit_text(str(ve))
    except Exception:
        logger.exception("Error processing photo message")
        await status_msg.edit_text(
            "Sorry, could not scan this screenshot right now. Please try again in a moment."
        )


async def handle_voice_or_audio(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    assert update.message is not None and update.effective_user is not None
    lang = pipeline.get_user_language(update.effective_user.id)
    media = update.message.voice or update.message.audio or update.message.document
    if media is None:
        return

    if not await _enforce_rate_limit(update):
        return

    duration_seconds = getattr(media, "duration", None)
    audio_err = validate_audio_limits(
        duration_seconds=duration_seconds,
        file_size_bytes=getattr(media, "file_size", None),
        max_duration_seconds=settings.max_audio_duration_seconds,
        max_mb=settings.max_audio_mb,
    )
    if audio_err:
        await update.message.reply_text(audio_err)
        return

    status_msg = await update.message.reply_text("Listening to audio & checking for scam patterns... please wait.")
    try:
        tg_file = await media.get_file()
        audio_bytes = bytes(await tg_file.download_as_bytearray())
        filename = getattr(media, "file_name", None) or "voice.ogg"

        if duration_seconds is None:
            wav_duration = get_wav_duration_seconds(audio_bytes)
            wav_err = validate_audio_limits(
                duration_seconds=wav_duration,
                file_size_bytes=len(audio_bytes),
                max_duration_seconds=settings.max_audio_duration_seconds,
                max_mb=settings.max_audio_mb,
            )
            if wav_err:
                await status_msg.edit_text(wav_err)
                return

        result = await pipeline.analyze_audio(audio_bytes, filename=filename, lang=lang)
        await _send_result(update, result)
        await status_msg.delete()
    except ValueError as ve:
        await status_msg.edit_text(str(ve))
    except Exception:
        logger.exception("Error processing voice/audio message")
        try:
            await status_msg.edit_text(
                "Sorry, could not analyze this audio right now. Please try again in a moment."
            )
        except Exception:
            await update.message.reply_text(
                "Sorry, could not analyze this audio right now. Please try again in a moment."
            )


async def checknumber_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    assert update.message is not None
    raw_number = " ".join(context.args).strip() if context.args else ""
    if not raw_number:
        await update.message.reply_text(
            "Usage: /checknumber <phone_number>\n"
            "Example: /checknumber +85512345678 or /checknumber 9876543210"
        )
        return

    res = check_phone_number(raw_number)

    meta_lines: list[str] = [f"Number: {res.normalized}"]
    if res.region_info:
        meta_lines.append(f"Region: {res.region_info}")
    if res.carrier_info:
        meta_lines.append(f"Original Carrier: {res.carrier_info} (may vary if ported)")
    if res.line_type:
        meta_lines.append(f"Line Type: {res.line_type}")
    if res.can_report:
        if res.community_reports > 0:
            meta_lines.append(
                f"Community Spam Reports: ⚠️ {res.community_reports} user(s) flagged this number"
            )
        else:
            meta_lines.append("Community Spam Reports: 0 (no reports logged yet)")

    reply = (
        f"{res.risk_badge}\n"
        + "\n".join(meta_lines)
        + f"\n\n{res.verdict}\n\n"
        + f"Advice: {res.advice}"
    )

    rows: list[list[InlineKeyboardButton]] = []
    if res.can_report and len(res.normalized) <= 32:
        rows.append(
            [
                InlineKeyboardButton(
                    "🚩 Report Number as Spam/Scam",
                    callback_data=f"repnum:{res.normalized}",
                )
            ]
        )
    rows.append(_reporting_row())

    await update.message.reply_text(
        reply,
        reply_markup=InlineKeyboardMarkup(rows),
    )


async def handle_report_number(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if query is None or not query.data or update.effective_user is None:
        return
    await query.answer()

    normalized = query.data.split(":", 1)[1].strip()
    if not normalized:
        return

    try:
        counted_new, total = record_phone_report(normalized, update.effective_user.id)
        existing_rows = (
            query.message.reply_markup.inline_keyboard
            if (query.message and query.message.reply_markup)
            else ()
        )
        url_rows = [list(row) for row in existing_rows if any(btn.url for btn in row)]
        await query.edit_message_reply_markup(
            reply_markup=InlineKeyboardMarkup(url_rows) if url_rows else None
        )

        if query.message:
            if counted_new:
                await query.message.reply_text(
                    f"🚩 Logged anonymized spam report for {normalized} (Total community reports: {total}). "
                    "Please also report it on Sanchar Saathi (Chakshu) for official telecom action."
                )
            else:
                await query.message.reply_text(
                    f"ℹ️ You have already reported {normalized} (Total community reports: {total})."
                )
    except Exception:
        logger.exception("Failed to log community phone report")


async def share_warning_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if query is None or not query.data:
        return
    await query.answer()

    try:
        scan_id = int(query.data.split(":", 1)[1])
    except (IndexError, ValueError):
        return

    warning_text = _FAMILY_SHARE_CACHE.get(scan_id)
    if not warning_text:
        warning_text = build_family_share_warning(
            "A suspicious scam message was detected. Do not click unknown links, scan reward QR codes, or share OTP/UPI PIN.",
            lang="en",
        )

    if query.message is not None:
        await query.message.reply_text(warning_text)


async def stats_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    assert update.message is not None and update.effective_user is not None
    user_id = update.effective_user.id

    if not settings.admin_id_set or user_id not in settings.admin_id_set:
        await update.message.reply_text(
            f"🔒 This command is restricted to the bot owner.\n(Your Telegram ID: {user_id})"
        )
        return

    try:
        stats = compute_bot_stats()
        await update.message.reply_text(format_stats_message(stats))
    except Exception:
        logger.exception("Error computing /stats")
        await update.message.reply_text("⚠️ Could not load stats right now. Please check Render logs.")


async def handle_feedback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if query is None or not query.data:
        return
    await query.answer()

    try:
        _, log_id_str, val_str = query.data.split(":")
        log_id = int(log_id_str)
        helpful = val_str == "1"
        pipeline.record_feedback(log_id, helpful=helpful)

        existing_rows = (
            query.message.reply_markup.inline_keyboard
            if (query.message and query.message.reply_markup)
            else ()
        )
        url_rows = [list(row) for row in existing_rows if any(btn.url for btn in row)]
        await query.edit_message_reply_markup(
            reply_markup=InlineKeyboardMarkup(url_rows) if url_rows else None
        )

        if query.message:
            if helpful:
                await query.message.reply_text("Thank you for your feedback! 🙏")
            else:
                await query.message.reply_text(
                    "Thanks for letting me know. Help improve the bot — was this message actually Safe or a Scam?",
                    reply_markup=_correction_keyboard(log_id),
                )
    except Exception:
        logger.exception("Failed to store feedback")


async def handle_correction(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if query is None or not query.data:
        return
    await query.answer()

    try:
        _, log_id_str, actual_label = query.data.split(":")
        pipeline.record_correction(int(log_id_str), actual_label=actual_label)
        await query.edit_message_text(
            f"✅ Logged as actually {actual_label.upper()} (anonymized). Thank you for helping improve accuracy!",
        )
    except Exception:
        logger.exception("Failed to store user correction")


def main() -> None:
    if not settings.telegram_bot_token:
        raise RuntimeError("TELEGRAM_BOT_TOKEN is missing in .env")

    app = ApplicationBuilder().token(settings.telegram_bot_token).build()
    app.add_handler(CommandHandler("start", start_command))
    app.add_handler(CommandHandler("help", start_command))
    app.add_handler(CommandHandler("language", language_command))
    app.add_handler(CallbackQueryHandler(handle_language_choice, pattern=r"^lang:[a-z]{2}$"))
    app.add_handler(CallbackQueryHandler(handle_feedback, pattern=r"^fb:\d+:[01]$"))
    app.add_handler(CallbackQueryHandler(handle_correction, pattern=r"^corr:\d+:(safe|scam)$"))
    app.add_handler(CallbackQueryHandler(handle_report_number, pattern=r"^repnum:"))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text))
    app.add_handler(MessageHandler(filters.PHOTO, handle_photo))
    app.add_handler(CommandHandler("checknumber", checknumber_command))
    audio_filter = (
        filters.VOICE
        | filters.AUDIO
        | filters.Document.AUDIO
        | filters.Document.FileExtension("wav")
        | filters.Document.FileExtension("mp3")
        | filters.Document.FileExtension("m4a")
        | filters.Document.FileExtension("ogg")
    )
    app.add_handler(MessageHandler(audio_filter, handle_voice_or_audio))
    app.add_handler(CommandHandler("stats", stats_command))
    app.add_handler(CallbackQueryHandler(share_warning_callback, pattern=r"^share:"))

    logger.info("Bot started in local polling mode. Press Ctrl+C to stop.")
    app.run_polling()


if __name__ == "__main__":
    main()