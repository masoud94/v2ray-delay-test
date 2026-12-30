# v2ray-delay-test

تست خودکار تاخیر کانفیگ‌های v2ray با GitHub Actions.

- هر ۳ ساعت یک بار کانفیگ‌ها از منبع دانلود می‌شوند.
- هر کانفیگ با Xray تست می‌شود.
- کانفیگ‌های سالم به ترتیب کمترین تاخیر در فایل متنی نوشته می‌شوند.

## فایل‌ها

- `results/configs.txt` — کانفیگ‌های سالم، به ترتیب تاخیر (برای استفاده مستقیم)
  - لینک مستقیم: https://raw.githubusercontent.com/masoud94/v2ray-delay-test/main/results/configs.txt
- `results/report.txt` — گزارش کامل: تاخیر، پروتکل، سرور و تعداد خطاها
  - لینک مستقیم: https://raw.githubusercontent.com/masoud94/v2ray-delay-test/main/results/report.txt

## منبع کانفیگ‌ها

https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/all_servers.txt

## نکته مهم

تست روی سرور گیت‌هاب اجرا می‌شود. این سرورها در ایران نیستند، پس عدد تاخیر با تاخیر از اینترنت ایران فرق دارد.
