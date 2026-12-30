import os
from pathlib import Path

def safe_filename(name):
    return os.path.basename(name)

def extract_text_from_file(path, ext):
    ext = ext.lower()
    if ext in (".txt",):
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    if ext == ".pdf":
        from pypdf import PdfReader
        r = PdfReader(str(path))
        return "\n".join(p.extract_text() or "" for p in r.pages)
    if ext == ".docx":
        from docx import Document
        d = Document(str(path))
        return "\n".join(p.text for p in d.paragraphs)
    if ext in (".csv",):
        import pandas as pd
        df = pd.read_csv(path)
        return df.to_string(index=False)
    if ext in (".xlsx",):
        import pandas as pd
        df = pd.read_excel(path)
        return df.to_string(index=False)
    if ext in (".eml",):
        import email
        with open(path, "rb") as f:
            msg = email.message_from_binary_file(f)
        body = ""
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    body += part.get_payload(decode=True).decode(errors="ignore")
        else:
            body = msg.get_payload(decode=True).decode(errors="ignore")
        return body
    if ext in (".mbox",):
        import mailbox
        mb = mailbox.mbox(str(path))
        out = []
        for m in mb:
            out.append(str(m.get_payload(decode=True) or m.get_payload()))
        return "\n".join(out)
    if ext in (".png",".jpg",".jpeg"):
        try:
            import easyocr
            reader = easyocr.Reader(["en"], gpu=False)
            res = reader.readtext(str(path), detail=0)
            return "\n".join(res)
        except Exception as e:
            return f"OCR_ERROR: {e}"
    return ""
