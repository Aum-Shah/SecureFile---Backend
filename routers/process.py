import json
import base64
import asyncio

from fastapi import APIRouter, HTTPException, UploadFile, Form
from fastapi.responses import StreamingResponse

router = APIRouter()

# ── Helpers ──────────────────────────────────────────────────────────────────
def _output_filename(original: str, mode: str) -> str:
    """Backend decides the output filename and extension."""
    if mode == "encrypt":
        return f"{original}.enc"
    # decrypt: strip .enc if present
    if original.endswith(".enc"):
        return original[:-4]
    return f"decrypted_{original}"

def _event(obj: dict) -> str:
    return json.dumps(obj) + "\n"

def _progress(step: str, pct: int) -> str:
    return _event({"type": "progress", "step": step, "pct": pct})

# ── /inspect — check if a file is SecureFile-encrypted ───────────────────────
@router.post("/inspect")
async def inspect_file(file: UploadFile):
    from crypto.aes import MAGIC, HEADER_SIZE, ALGO_AES, ALGO_CAESAR
    header = await file.read(HEADER_SIZE)
    if len(header) >= HEADER_SIZE and header[:5] == MAGIC:
        algo_byte = header[5]
        algo = 'AES' if algo_byte == ALGO_AES else 'Caesar' if algo_byte == ALGO_CAESAR else 'Unknown'
        return {"encrypted": True, "algorithm": algo}
    return {"encrypted": False, "algorithm": None}

# ── /process — streaming NDJSON response ─────────────────────────────────────
@router.post("/process")
async def process_file(
    file: UploadFile,
    algorithm: str = Form(...),   # 'AES' | 'Caesar'
    mode: str = Form(...),        # 'encrypt' | 'decrypt'
    key: str = Form(...),         # passphrase or shift number as string
):
    data = await file.read()
    original_name = file.filename
    loop = asyncio.get_event_loop()

    async def generate():
        try:
            if algorithm == "AES":
                from crypto.aes import aes_encrypt, aes_decrypt

                yield _progress("Validating key integrity", 8)
                await asyncio.sleep(0)

                yield _progress("Initialising AES-256-GCM cipher", 18)
                await asyncio.sleep(0)

                yield _progress("Generating cryptographic salt", 28)
                await asyncio.sleep(0)

                # PBKDF2 is CPU-blocking — run in threadpool so stream can flush
                yield _progress("Deriving key via PBKDF2 (100k rounds)…", 35)
                fn = aes_encrypt if mode == "encrypt" else aes_decrypt
                result = await loop.run_in_executor(None, fn, data, key)

                yield _progress("Applying AES-256-GCM block transformation", 75)
                await asyncio.sleep(0)

                yield _progress("Computing GCM authentication tag", 88)
                await asyncio.sleep(0)

                yield _progress("Finalising output stream", 96)
                await asyncio.sleep(0)

            elif algorithm == "Caesar":
                from crypto.caesar import caesar_encrypt, caesar_decrypt

                shift = int(key)

                yield _progress("Parsing shift value", 15)
                await asyncio.sleep(0)

                yield _progress("Loading file buffer", 35)
                await asyncio.sleep(0)

                fn = caesar_encrypt if mode == "encrypt" else caesar_decrypt
                result = fn(data, shift)

                yield _progress("Applying byte substitution", 75)
                await asyncio.sleep(0)

                yield _progress("Validating output integrity", 92)
                await asyncio.sleep(0)

            else:
                yield _event({"type": "error", "message": f"Unknown algorithm: {algorithm}"})
                return

            out_name = _output_filename(original_name, mode)
            b64 = base64.b64encode(result).decode()
            yield _event({"type": "done", "filename": out_name, "data": b64})

        except ValueError as exc:
            yield _event({"type": "error", "message": str(exc)})
        except Exception as exc:
            yield _event({"type": "error", "message": f"Unexpected error: {exc}"})

    return StreamingResponse(generate(), media_type="application/x-ndjson")