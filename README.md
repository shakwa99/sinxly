# Sinxly

موقع وسيط لتبديل/بيع الحسابات مع نظام تقييم بالنجوم (نسخة معدّلة للنشر).

## التشغيل المحلي
```bash
pip install -r requirements.txt
python app.py
```
افتح: http://localhost:5000

## النشر على Render
1. ارفع الملفات على GitHub.
2. أنشئ Web Service على Render واربط المستودع.
3. Build Command: `pip install -r requirements.txt`
4. Start Command: `gunicorn app:app`
5. أضف `SINXLY_SECRET` في Environment Variables.

⚠️ غيّر باسورد حساب `admin` الافتراضي فورًا بعد أول دخول.
