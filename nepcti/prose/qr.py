"""Copied from `nepcti/qr.py`, 29 November 2026.

Chatter copies rather than imports, so that neither tool can break
the other. This file is lineage, not original work. If it is changed
here, this header says so.

Unchanged. Decodes via ctypes, so it needs no package.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import io

from .. import safety

MAX_IMAGE_BYTES = 4 * 1024 * 1024
MAX_PIXELS = 40_000_000
MAX_SIDE = 4000
MAX_SYMBOLS = 10

ZBAR_QRCODE = 64
ZBAR_CFG_ENABLE = 0
FOURCC_Y800 = sum(ord(char) << (8 * index) for index, char in enumerate("Y800"))

_backend = None
_zbar = None


def _load_pillow():
    try:
        from PIL import Image
    except ImportError:
        return None
    # A small file can declare a huge image. Cap it before anything is decoded.
    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    return Image


def _zbar_candidates() -> list:
    """Where the zbar library may be, most specific first.

    Linux and macOS find it by name. Windows has no system zbar, but the
    pyzbar wheel ships libzbar-64.dll with its libiconv.dll beside it, and
    the DLL directory has to be registered for that dependency to load.
    """
    import os

    found = []
    named = ctypes.util.find_library("zbar")
    if named:
        found.append(named)
    if os.name == "nt":
        try:
            import importlib.util
            spec = importlib.util.find_spec("pyzbar")
            if spec and spec.submodule_search_locations:
                folder = list(spec.submodule_search_locations)[0]
                dll = os.path.join(folder, "libzbar-64.dll")
                if os.path.exists(dll):
                    os.add_dll_directory(folder)
                    found.append(dll)
        except (ImportError, OSError, ValueError):
            pass
    found.append("libzbar.so.0")
    return found


def _load_zbar():
    global _zbar
    if _zbar is not None:
        return _zbar
    lib = None
    for path in _zbar_candidates():
        try:
            lib = ctypes.CDLL(path)
            break
        except OSError:
            continue
    if lib is None:
        _zbar = False
        return False
    try:
        lib.zbar_image_scanner_create.restype = ctypes.c_void_p
        lib.zbar_image_scanner_destroy.argtypes = [ctypes.c_void_p]
        lib.zbar_image_scanner_set_config.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int
        ]
        lib.zbar_image_create.restype = ctypes.c_void_p
        lib.zbar_image_destroy.argtypes = [ctypes.c_void_p]
        lib.zbar_image_set_format.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        lib.zbar_image_set_size.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint]
        lib.zbar_image_set_data.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p
        ]
        lib.zbar_scan_image.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.zbar_image_first_symbol.restype = ctypes.c_void_p
        lib.zbar_image_first_symbol.argtypes = [ctypes.c_void_p]
        lib.zbar_symbol_next.restype = ctypes.c_void_p
        lib.zbar_symbol_next.argtypes = [ctypes.c_void_p]
        lib.zbar_symbol_get_type.restype = ctypes.c_int
        lib.zbar_symbol_get_type.argtypes = [ctypes.c_void_p]
        lib.zbar_symbol_get_data.restype = ctypes.c_char_p
        lib.zbar_symbol_get_data.argtypes = [ctypes.c_void_p]
    except AttributeError:
        _zbar = False
        return False
    _zbar = lib
    return lib


def backend() -> str:
    """Which decoder is in use, or an empty string when none is."""
    global _backend
    if _backend is not None:
        return _backend
    if _load_pillow() is None:
        _backend = ""
        return _backend
    try:
        import pyzbar.pyzbar  # noqa: F401

        _backend = "pyzbar"
        return _backend
    except ImportError:
        pass
    try:
        import cv2  # noqa: F401

        _backend = "opencv"
        return _backend
    except ImportError:
        pass
    _backend = "libzbar" if _load_zbar() else ""
    return _backend


def available() -> bool:
    """Return True if a QR code reader is installed."""
    return bool(backend())


def _grey(data: bytes):
    """Open an image defensively and return a bounded greyscale copy."""
    Image = _load_pillow()
    if Image is None:
        return None
    try:
        image = Image.open(io.BytesIO(data))
        if image.width * image.height > MAX_PIXELS:
            return None
        image = image.convert("L")
        if max(image.size) > MAX_SIDE:
            scale = MAX_SIDE / max(image.size)
            image = image.resize(
                (max(1, int(image.width * scale)), max(1, int(image.height * scale)))
            )
        return image
    except Exception:
        return None


def _decode_pyzbar(image) -> list:
    from pyzbar.pyzbar import decode

    found = []
    for symbol in decode(image)[:MAX_SYMBOLS]:
        try:
            found.append(symbol.data.decode("utf-8", "replace"))
        except Exception:
            continue
    return found


def _decode_opencv(image) -> list:
    import cv2
    import numpy

    array = numpy.array(image)
    detector = cv2.QRCodeDetector()
    try:
        ok, texts, _, _ = detector.detectAndDecodeMulti(array)
    except Exception:
        return []
    if not ok or texts is None:
        return []
    return [text for text in list(texts)[:MAX_SYMBOLS] if text]


def _decode_libzbar(image) -> list:
    lib = _load_zbar()
    if not lib:
        return []
    raw = image.tobytes()
    scanner = lib.zbar_image_scanner_create()
    if not scanner:
        return []
    handle = None
    found = []
    try:
        lib.zbar_image_scanner_set_config(scanner, 0, ZBAR_CFG_ENABLE, 1)
        handle = lib.zbar_image_create()
        if not handle:
            return []
        lib.zbar_image_set_format(handle, FOURCC_Y800)
        lib.zbar_image_set_size(handle, image.width, image.height)
        buffer = ctypes.create_string_buffer(raw, len(raw))
        lib.zbar_image_set_data(handle, buffer, len(raw), None)
        if lib.zbar_scan_image(scanner, handle) <= 0:
            return []
        symbol = lib.zbar_image_first_symbol(handle)
        while symbol and len(found) < MAX_SYMBOLS:
            if lib.zbar_symbol_get_type(symbol) == ZBAR_QRCODE:
                data = lib.zbar_symbol_get_data(symbol)
                if data:
                    found.append(data.decode("utf-8", "replace"))
            symbol = lib.zbar_symbol_next(symbol)
    finally:
        if handle:
            lib.zbar_image_destroy(handle)
        lib.zbar_image_scanner_destroy(scanner)
    return found


def decode_image(data: bytes) -> list:
    """Return the strings in any QR codes in this image. Never raises."""
    if not data or len(data) > MAX_IMAGE_BYTES:
        return []
    which = backend()
    if not which:
        return []
    image = _grey(data)
    if image is None:
        return []
    try:
        if which == "pyzbar":
            found = _decode_pyzbar(image)
        elif which == "opencv":
            found = _decode_opencv(image)
        else:
            found = _decode_libzbar(image)
    except Exception:
        return []
    return [safety.truncate_input(item) for item in found if item]
