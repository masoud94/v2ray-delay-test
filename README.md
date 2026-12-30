# v2ray-delay-test

تست خودکار تاخیر کانفیگ‌های v2ray با GitHub Actions.

- هر ۳ ساعت یک بار کانفیگ‌ها از منبع دانلود می‌شوند.
- هر کانفیگ با Xray تست می‌شود.
- فقط کانفیگ‌های سالم با تاخیر زیر ۲۵۰ میلی‌ثانیه، به ترتیب کمترین تاخیر در فایل متنی نوشته می‌شوند.

## فایل‌ها

- `results/configs.txt` —کانفیگ‌های سالم با تاخیر زیر ۲۵۰ میلی‌ثانیه، به ترتیب تاخیر (برای استفاده مستقیم) <br><b>
https://raw.githubusercontent.com/masoud94/v2ray-delay-test/refs/heads/main/results/configs.txt
<br>
<center>
  تصویر زیر را اسکن کنید
  <br>
  <img src="https://github.com/masoud94/v2ray-delay-test/blob/main/qr-negareno-859951.png" width="200" height="200">
</center>
<hr>

- `results/report.txt` — گزارش کامل: تاخیر، پروتکل، سرور و تعداد خطاها <br><b>
https://raw.githubusercontent.com/masoud94/v2ray-delay-test/refs/heads/main/results/report.txt
  </b>
  <hr>




## نکته مهم

تست روی سرور گیت‌هاب اجرا می‌شود. این سرورها در ایران نیستند، پس عدد تاخیر با تاخیر از اینترنت ایران فرق دارد.
