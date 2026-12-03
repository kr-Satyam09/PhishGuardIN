"""Decodes QR codes in forwarded screenshots using OpenCV (no external DLLs needed on Windows)."""

import logging
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import cv2
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


class QRScanResult(BaseModel):
    raw_payloads: list[str] = Field(default_factory=list)
    upi_payment_found: bool = False
    upi_payee_name: str | None = None
    upi_amount: str | None = None
    upi_note: str | None = None
    qr_urls: list[str] = Field(default_factory=list)


def parse_qr_payloads(payloads: list[str]) -> QRScanResult:
    """Parses decoded QR strings for UPI payment links (upi://pay) and embedded URLs."""
    result = QRScanResult(raw_payloads=payloads)

    for payload in payloads:
        text = payload.strip()
        if not text:
            continue

        lower = text.lower()
        if lower.startswith("upi://pay") or lower.startswith("upi://mandate"):
            result.upi_payment_found = True
            parsed = urlparse(text)
            params = parse_qs(parsed.query)

            pn = params.get("pn", [None])[0]
            am = params.get("am", [None])[0]
            tn = params.get("tn", [None])[0]

            if pn and not result.upi_payee_name:
                result.upi_payee_name = pn.strip()
            if am and not result.upi_amount:
                result.upi_amount = am.strip()
            if tn and not result.upi_note:
                result.upi_note = tn.strip()
        elif lower.startswith(("http://", "https://", "www.")):
            result.qr_urls.append(text)

    return result


def build_qr_context(qr_result: QRScanResult) -> str:
    """Formats decoded QR findings into a safe, PII-free text snippet for rules.py."""
    parts: list[str] = []

    if qr_result.upi_payment_found:
        details = ["[QR_UPI_PAYMENT] QR code triggers an outgoing UPI payment"]
        if qr_result.upi_amount:
            details.append(f"of Rs {qr_result.upi_amount}")
        if qr_result.upi_payee_name:
            details.append(f"to {qr_result.upi_payee_name}")
        if qr_result.upi_note:
            details.append(f"(note: {qr_result.upi_note})")
        parts.append(" ".join(details))

    if qr_result.qr_urls:
        parts.append("QR embedded links: " + " ".join(qr_result.qr_urls))

    return " ".join(parts).strip()


class ScreenshotQRScanner:
    """Detects and decodes QR codes in screenshots via OpenCV's built-in QRCodeDetector."""

    def __init__(self) -> None:
        self._detector = cv2.QRCodeDetector()

    def scan(self, image_path: Path) -> QRScanResult:
        image = cv2.imread(str(image_path))
        if image is None:
            logger.warning("OpenCV could not read image for QR scan: %s", image_path)
            return QRScanResult()

        payloads: list[str] = []

        try:
            ok, decoded_list, _, _ = self._detector.detectAndDecodeMulti(image)
            if ok and decoded_list:
                payloads.extend(p.strip() for p in decoded_list if p and p.strip())
        except cv2.error:
            pass

        if not payloads:
            try:
                single, _, _ = self._detector.detectAndDecode(image)
                if single and single.strip():
                    payloads.append(single.strip())
            except cv2.error:
                pass

        unique_payloads = list(dict.fromkeys(payloads))
        if unique_payloads:
            logger.info("Decoded %d QR payload(s) from screenshot", len(unique_payloads))
        return parse_qr_payloads(unique_payloads)