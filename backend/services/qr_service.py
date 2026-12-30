import cv2
from backend.services.url_service import inspect_url

def decode_qr(path):
    img = cv2.imread(str(path))
    if img is None:
        return {"error": "Invalid image"}
    detector = cv2.QRCodeDetector()
    data, bbox, _ = detector.detectAndDecode(img)
    if not data:
        try:
            from pyzbar.pyzbar import decode as zdecode
            decoded = zdecode(img)
            if decoded:
                data = decoded[0].data.decode("utf-8", errors="ignore")
        except Exception:
            pass
    if not data:
        return {"error": "No QR code found"}
    result = {"decoded": data}
    if data.startswith("http"):
        result["url_inspection"] = inspect_url(data)
    return result
