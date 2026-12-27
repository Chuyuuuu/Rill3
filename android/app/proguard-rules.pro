# Keep Rill Android service & tile entry points
-keep class com.chuyuuuu.rill.service.** { *; }
-keep class com.chuyuuuu.rill.MainActivity { *; }
-keep class com.chuyuuuu.rill.RillApplication { *; }

# Keep ZXing barcode scanner classes
-keep class com.journeyapps.barcodescanner.** { *; }
-keep class com.google.zxing.** { *; }
