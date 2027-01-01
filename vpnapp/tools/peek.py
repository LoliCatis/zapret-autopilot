"""Печатает маленькую копию снимка экрана в журнал проверки."""
import base64, io, sys
from PIL import Image
i = Image.open(sys.argv[1]).convert("RGB"); i.thumbnail((900, 700))
b = io.BytesIO(); i.save(b, "JPEG", quality=55)
print("SHOT " + base64.b64encode(b.getvalue()).decode())
