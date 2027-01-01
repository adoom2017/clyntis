-keep class org.clyntis.android.core.NativeBridge { *; }
-keep class org.clyntis.android.core.VpnProtector { *; }
-keep class org.clyntis.android.core.CoreException { *; }
-keepattributes *Annotation*,InnerClasses
-keepclassmembers class org.clyntis.android.** {
    @kotlinx.serialization.Serializable <fields>;
}
