// A2R Link — ملف واحد فيه البرنامج كله (Kotlin، Android 5+ بدون مكتبات خارجية)
// بيحسب استهلاك الجهاز ده (واي فاي / باقة، لكل يوم ولكل تطبيق) + وقت الشاشة + المواقع اللي اتفتحت في المتصفح،
// وبيبعتهم لتطبيق A2R Home على واي فاي البيت بس (سيرفر صغير على بورت 47810 + كود ربط).
// 1.5: نقل ملفات بين أجهزة A2R على نفس الواي فاي — عرض (اسم/حجم/مرسل) ← قبول/رفض ← النقل. المستلم بيتحفظ في Download/A2R.
// VPN محلي اختياري لتحديد السرعة بس (مقفول افتراضيًا، بيتفعّل من Home أو الإعدادات) — الترافيك بيطلع من نفس الشبكة من غير سيرفر برّه.
// مفيش أي اتصال بالإنترنت من التطبيق نفسه غير التحديث: بيرد بس على أجهزة الشبكة الداخلية.
// PF1: الكمبيوتر يوصل لملفات التلفون ويقراها (قراية بس) بعد موافقة «موافق دايمًا» — موافقة لوحدها، غير موافقة استقبال الملفات.
// حظر المواقع: شريط العنوان بس (Accessibility، من غير VPN) — في المتصفحات ونوافذ المتصفح جوه التطبيقات والـPWA،
// وبره المتصفحات المعروفة الحظر بس من غير أي تسجيل مواقع.
// 1.6: حماية — الإعدادات بكلمة سر (بتتعمل أول مرة تفتحها)، و«منع المسح» (مدير الجهاز) و«قفل صفحات الإعدادات» — كل واحدة بزرار لوحدها، مقفولين من الأول.
// الأيقونة في آخر الملف (A2R-ASSETS) وملف build.yml بيطلعها وقت البناء.
package com.a2r.link

import android.Manifest
import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Activity
import android.app.AppOpsManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.BroadcastReceiver
import android.content.ContentValues
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Rect
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.ConnectivityManager
import android.net.TrafficStats
import android.net.VpnService
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import android.provider.MediaStore
import android.provider.Settings
import android.telephony.TelephonyManager
import android.text.InputType
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.URL
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Calendar
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

const val VERSION = "1.6.1"
const val HTTP_PORT = 47810
const val UDP_PORT = 47811
const val KEEP_DAYS = 62
const val DAY_MS = 86_400_000L

// ====================== منطق صافي (من غير أندرويد — عليه اختبارات) ======================
object Pure {
    private val HOST_RE = Regex("^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
    private val IP_RE = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")
    private val BAD_SCHEMES = listOf("chrome:", "about:", "file:", "content:", "data:", "javascript:", "edge:", "brave:", "opera:", "view-source:", "intent:", "blob:", "chrome-native:", "samsung:", "internet-native:")

    /** النص اللي في شريط العنوان → (الموقع، الرابط الكامل لو باين). null = مش رابط (بحث / بيكتب / صفحة داخلية) */
    fun parseAddress(raw: String?): Pair<String, String?>? {
        if (raw == null) return null
        var t = raw.trim().trimEnd('/')
        if (t.isEmpty() || t.length > 2000) return null
        if (t.any { it.isWhitespace() }) return null
        val low = t.lowercase(Locale.ROOT)
        if (BAD_SCHEMES.any { low.startsWith(it) }) return null
        var scheme = "https"
        when {
            low.startsWith("https://") -> t = t.substring(8)
            low.startsWith("http://") -> { t = t.substring(7); scheme = "http" }
            low.contains("://") -> return null
        }
        val cut = t.indexOfFirst { it == '/' || it == '?' || it == '#' }
        var hostPart = if (cut >= 0) t.substring(0, cut) else t
        val rest = if (cut >= 0) t.substring(cut) else ""
        if (hostPart.contains('@')) hostPart = hostPart.substringAfterLast('@')
        hostPart = hostPart.substringBefore(':').lowercase(Locale.ROOT).trimEnd('.')
        val ip = IP_RE.matchEntire(hostPart)
        val ok = if (ip != null) ip.groupValues.drop(1).all { (it.toIntOrNull() ?: 999) <= 255 } else HOST_RE.matches(hostPart)
        if (!ok) return null
        val host = normHost(hostPart)
        val url = if (rest.length > 1) "$scheme://$hostPart$rest" else null
        return Pair(host, url)
    }

    fun normHost(h: String): String = h.lowercase(Locale.ROOT).removePrefix("www.")

    /** عدّاد زاد ولا اتصفّر (ريستارت) */
    fun counterDelta(last: Long, cur: Long): Long = when {
        cur < 0 -> 0
        last < 0 -> 0
        cur >= last -> cur - last
        else -> cur // الجهاز اتقفل وفتح: العداد بدأ من الأول
    }

    /** الزيارة الحالية: نفس الموقع ومكملش 10 دقايق من آخر مرة اتشاف = نفس الزيارة */
    const val SAME_VISIT_MS = 10 * 60_000L

    fun sameVisit(lastHost: String?, lastSeen: Long, host: String, now: Long): Boolean =
        lastHost == host && now - lastSeen in 0..SAME_VISIT_MS

    fun dayKey(ms: Long): String {
        val c = Calendar.getInstance(); c.timeInMillis = ms
        return String.format(Locale.ROOT, "%04d-%02d-%02d", c.get(Calendar.YEAR), c.get(Calendar.MONTH) + 1, c.get(Calendar.DAY_OF_MONTH))
    }

    fun dayStart(ms: Long): Long {
        val c = Calendar.getInstance(); c.timeInMillis = ms
        c.set(Calendar.HOUR_OF_DAY, 0); c.set(Calendar.MINUTE, 0); c.set(Calendar.SECOND, 0); c.set(Calendar.MILLISECOND, 0)
        return c.timeInMillis
    }

    /** بداية اليوم اللي بعده (بيتعامل صح مع تغيير الساعة الصيفي) */
    fun nextDay(start: Long): Long {
        val c = Calendar.getInstance(); c.timeInMillis = start
        c.add(Calendar.DAY_OF_MONTH, 1)
        return c.timeInMillis
    }

    /** وقت الشاشة من أحداث فتح/قفل التطبيقات (1 = قدام، 2 = راح ورا، 16 = الشاشة قفلت) */
    fun foregroundTimes(events: List<Triple<String, Int, Long>>, start: Long, end: Long): Map<String, Long> {
        val out = HashMap<String, Long>()
        val open = HashMap<String, Long>()
        val seen = HashSet<String>()
        for ((pkg, type, t0) in events.sortedBy { it.third }) {
            val t = t0.coerceIn(start, end)
            when (type) {
                1 -> { if (!open.containsKey(pkg)) open[pkg] = t }
                2 -> {
                    // راح ورا من غير ما نشوفه جه قدام = كان مفتوح من أول اليوم
                    val s = open.remove(pkg) ?: (if (pkg !in seen) start else null)
                    if (s != null && t > s) out[pkg] = (out[pkg] ?: 0) + (t - s)
                }
                16, 17 -> { for ((p, s) in open) if (t > s) out[p] = (out[p] ?: 0) + (t - s); open.clear() }
            }
            seen.add(pkg)
        }
        for ((p, s) in open) if (end > s) out[p] = (out[p] ?: 0) + (end - s)
        return out
    }

    fun fmtBytes(b: Long): String = when {
        b < 1024 -> "$b B"
        b < 1024L * 1024 -> String.format(Locale.ROOT, "%.1f KB", b / 1024.0)
        b < 1024L * 1024 * 1024 -> String.format(Locale.ROOT, "%.1f MB", b / 1048576.0)
        b < 1024L * 1024 * 1024 * 1024 -> String.format(Locale.ROOT, "%.2f GB", b / 1073741824.0)
        else -> String.format(Locale.ROOT, "%.2f TB", b / 1099511627776.0)
    }

    fun fmtDur(ms: Long): String {
        val m = ms / 60000
        return if (m < 60) "$m د" else "${m / 60} س ${m % 60} د"
    }

    fun isLan(a: InetAddress): Boolean = a.isLoopbackAddress || a.isSiteLocalAddress || a.isLinkLocalAddress ||
        (a.address.size == 16 && a.address[0].toInt() and 0xFE == 0xFC) // IPv6 ULA

    fun safeEq(a: String, b: String): Boolean = MessageDigest.isEqual(a.toByteArray(), b.toByteArray())

    // ---- 1.4: الحظر (القواعد جاية من A2R Home) ----
    /** نفس الخدمة ليها أكتر من دومين: حظر أي واحد فيهم يقفل الباقي، حتى لو الحظر اتكتب يدويًا بدومين واحد بس.
     *  يوتيوب: youtube.com وyoutu.be وyoutube-nocookie.com (وكل اللي تحتهم زي m/music).
     *  YouTube Kids (youtubekids.com) مش فيهم قصدًا — حظر يوتيوب ميقفلش Kids. */
    private val ALIAS_GROUPS = listOf(setOf("youtube.com", "youtu.be", "youtube-nocookie.com"))

    /** الموقع ده (أو أي حاجة تحته) محظور؟ youtube.com بيقفل m.youtube.com وyoutu.be، بس مش notyoutube.com ولا youtubekids.com */
    fun hostBlocked(host: String, domains: Collection<String>): Boolean {
        val h = normHost(host)
        val doms = HashSet<String>()
        for (d0 in domains) {
            val d = normHost(d0.trim())
            if (d.isNotEmpty()) doms.add(d)
        }
        for (g in ALIAS_GROUPS) if (g.any { it in doms }) doms.addAll(g)
        for (d in doms) if (h == d || h.endsWith(".$d")) return true
        return false
    }

    /** تطبيقات عمرنا ما نقفلها: Link نفسه، الإعدادات، التليفون والطوارئ، شاشة النظام، الشاشة الرئيسية */
    val NEVER_APPS = setOf(
        "com.a2r.link", "com.a2r.home", "android", "com.android.settings", "com.android.systemui", "com.android.phone", "com.android.dialer",
        "com.google.android.dialer", "com.samsung.android.dialer", "com.android.server.telecom", "com.android.emergency", "com.google.android.apps.safetyhub",
        "com.android.contacts", "com.samsung.android.app.contacts", "com.android.packageinstaller", "com.google.android.packageinstaller",
        "com.android.launcher", "com.android.launcher3", "com.google.android.apps.nexuslauncher", "com.sec.android.app.launcher", "com.miui.home",
        "com.bbk.launcher2", "com.vivo.launcher", "com.oppo.launcher", "com.realme.launcher", "com.huawei.android.launcher", "com.transsion.hilauncher",
    )
    private val PKG_RE = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$")
    private val DOM_RE = Regex("^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9-]{2,63}$")

    fun pkgOk(p: String, extraNever: Set<String> = emptySet()): Boolean = PKG_RE.matches(p) && p !in NEVER_APPS && p !in extraNever
    fun domainOk(d: String): Boolean = d.length <= 100 && DOM_RE.matches(d)

    val FB_PKGS = setOf("com.facebook.katana", "com.facebook.lite")
    /** تطبيق يوتيوب نفسه: حظر موقع يوتيوب يقفله كمان، لأن متصفحات قديمة بتحوّل youtube.com للتطبيق.
     *  YouTube Kids مش هنا قصدًا. */
    val YT_PKGS = setOf("com.google.android.youtube", "app.revanced.android.youtube")
    fun youtubeAppBlocked(sites: Collection<String>): Boolean = hostBlocked("youtube.com", sites)
    private val FB_VIDEO_WORDS = listOf("reels", "reel", "watch", "video", "videos", "ريلز", "فيديو", "الفيديو", "فيديوهات", "مقاطع ريلز")

    /** فيسبوك: تبويب الفيديو/Reels متختار؟ (selected + اسمه فيه كلمة فيديو) — تجريبي وبحذر */
    fun fbVideoTab(desc: String?, selected: Boolean): Boolean {
        if (!selected || desc == null) return false
        val d = desc.lowercase(Locale.ROOT)
        return FB_VIDEO_WORDS.any { w -> d == w || d.startsWith("$w,") || d.startsWith("$w ") || d.startsWith("$w،") || d.contains(", $w") && d.length < 40 }
    }

    // ---------- 1.6: «قفل صفحات الإعدادات» — هل الشاشة دي صفحة بتقفل/تمسح A2R Link؟ ----------
    /** تطبيقات الإعدادات اللي بنراقبها (لما الحماية شغالة بس) */
    val GUARD_PKGS = setOf(
        "com.android.settings", "com.samsung.accessibility", "com.samsung.android.accessibility",
        "com.android.packageinstaller", "com.google.android.packageinstaller", "com.samsung.android.packageinstaller", "com.miui.packageinstaller",
        "com.miui.securitycenter", "com.coloros.safecenter", "com.oplus.safecenter", "com.huawei.systemmanager",
        "com.android.permissioncontroller", "com.google.android.permissioncontroller",
    )

    /** توحيد الكلام: حروف صغيرة، أ/إ/آ → ا، ى → ي، ة → ه، من غير تطويل/علامات تنصيص، مسافة واحدة */
    fun gnorm(t: String): String {
        val b = StringBuilder(t.length)
        for (ch in t.lowercase(Locale.ROOT)) {
            when (ch) {
                'أ', 'إ', 'آ', 'ٱ' -> b.append('ا')
                'ى' -> b.append('ي')
                'ة' -> b.append('ه')
                'ـ', '«', '»', '"', '“', '”', '\'', '\u200F', '\u200E', '\u200B' -> {}
                '\u00A0' -> b.append(' ')
                else -> b.append(ch)
            }
        }
        return b.toString().replace(Regex("\\s+"), " ").trim()
    }

    const val G_LABEL = "a2r link"
    /** كلام بيظهر في صفحة التطبيق/مسحه/مدير الجهاز/الوصول للاستخدام — مش في قوايم التطبيقات العادية */
    private val G_KEYS = listOf(
        // إيقاف إجباري
        "force stop", "ايقاف اجباري", "فرض الايقاف", "فرض ايقاف", "ايقاف قسري", "ايقاف بالقوه", "اجبار علي الايقاف", "اجبار الايقاف",
        // مسح التطبيق
        "uninstall", "الغاء التثبيت", "الغاء تثبيت", "ازاله التثبيت", "ازاله تثبيت",
        // مسح البيانات (بيمسح كلمة السر والربط)
        "clear data", "clear storage", "clear all data", "مسح البيانات", "مسح التخزين", "مسح كل البيانات", "حذف البيانات", "مسح بيانات",
        // مدير الجهاز
        "deactivate", "الغاء التنشيط", "الغاء تنشيط", "ايقاف التنشيط", "device admin", "مشرف الجهاز", "مسؤول الجهاز", "مدير الجهاز",
        // الوصول لبيانات الاستخدام (صفحة التطبيق نفسه)
        "permit usage access", "allow usage access", "allow usage tracking", "السماح بالوصول الي بيانات الاستخدام", "السماح بتتبع الاستخدام",
    )
    /** تسهيل الاستخدام: الفعل واسم Link في نفس السطر («استخدام A2R Link — المواقع» / «إيقاف A2R Link — المواقع؟») */
    private val G_ACC_VERBS = listOf("use", "stop", "turn off", "استخدام", "ايقاف", "ايقاف تشغيل", "تعطيل", "اختصار")

    /** texts = كل الكلام اللي على الشاشة (text + contentDescription). true = صفحة بتقفل/تمسح Link */
    fun guardHit(texts: Collection<String>): Boolean {
        var label = false; var key = false
        for (t0 in texts) {
            val t = gnorm(t0)
            if (t.isEmpty()) continue
            val hasLabel = t.contains(G_LABEL)
            if (hasLabel) {
                label = true
                // فعل + اسم Link في نفس السطر = صفحة/تأكيد تسهيل الاستخدام بتاع Link
                val i = t.indexOf(G_LABEL)
                val w = t.substring(0, i).trimEnd()
                if (G_ACC_VERBS.any { v -> w == v || w.endsWith(" $v") }) return true
                if (t.contains("shortcut") && i < 2) return true
            }
            if (!key && t.length <= 80 && G_KEYS.any { k -> t.contains(k) }) key = true
            if (label && key) return true
        }
        return false
    }

    /** عنوان الصفحة فوق = Reels/فيديو بالظبط */
    fun fbVideoTitle(text: String?): Boolean {
        val t = text?.trim()?.lowercase(Locale.ROOT) ?: return false
        return t in setOf("reels", "watch", "video", "ريلز", "فيديو", "الفيديو")
    }
}

// ====================== 1.6.1: قايمة كل التطبيقات المتسطّبة (لـ A2R Home علشان يختار منها في الحظر) ======================
// بتطلع التطبيقات اللي ليها أيقونة في الشاشة الرئيسية بس (MAIN/LAUNCHER)، من غير Link والتطبيقات اللي عمرنا ما بنقفلها.
// مفيش صلاحية جديدة (QUERY_ALL_PACKAGES موجودة من 1.1). القايمة متخزنة دقيقتين، والأيقونات 48px PNG في الرام.
object InstalledApps {
    private const val TTL = 2 * 60_000L
    private const val MAX = 400
    private const val ICON_PX = 48
    @Volatile private var cache: JSONObject? = null
    @Volatile private var at = 0L
    private val icons = LinkedHashMap<String, String>()

    fun list(c: Context): JSONObject {
        val now = System.currentTimeMillis()
        cache?.let { if (now - at < TTL) return it }
        val pm = c.packageManager
        val homes = try {
            pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME), 0).mapNotNull { it.activityInfo?.packageName }.toSet()
        } catch (e: Exception) { emptySet() }
        val seen = HashSet<String>()
        val rows = ArrayList<Triple<String, String, Boolean>>()
        try {
            for (ri in pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)) {
                val ai = ri.activityInfo?.applicationInfo ?: continue
                val pkg = ai.packageName ?: continue
                if (!seen.add(pkg)) continue
                if (pkg == c.packageName || !Pure.pkgOk(pkg, homes)) continue
                val n = try { pm.getApplicationLabel(ai).toString().trim() } catch (e: Exception) { pkg }
                val sys = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 && (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                rows.add(Triple(pkg, if (n.isEmpty()) pkg else n, sys))
            }
        } catch (e: Exception) {}
        rows.sortWith(compareBy<Triple<String, String, Boolean>> { it.third }.thenBy { it.second.lowercase(Locale.ROOT) })
        val a = JSONArray()
        for (r in rows.take(MAX)) a.put(JSONObject().put("p", r.first).put("n", r.second).put("sys", r.third))
        val o = JSONObject().put("apps", a).put("total", rows.size).put("at", now)
        cache = o; at = now
        return o
    }

    /** أيقونات لحد 40 تطبيق مرة واحدة: {p: PNG base64}. اللي مش متسطّب بيتساب */
    fun icons(c: Context, pkgs: List<String>): JSONObject {
        val out = JSONObject()
        for (p in pkgs.take(40)) {
            if (!Pure.pkgOk(p)) continue
            val hit = synchronized(icons) { icons[p] }
            if (hit != null) { out.put(p, hit); continue }
            val b64 = try {
                val d = c.packageManager.getApplicationIcon(p)
                val bm = Bitmap.createBitmap(ICON_PX, ICON_PX, Bitmap.Config.ARGB_8888)
                val cv = Canvas(bm)
                d.setBounds(0, 0, ICON_PX, ICON_PX); d.draw(cv)
                val bo = ByteArrayOutputStream()
                bm.compress(Bitmap.CompressFormat.PNG, 100, bo); bm.recycle()
                Base64.encodeToString(bo.toByteArray(), Base64.NO_WRAP)
            } catch (e: Exception) { null } ?: continue
            synchronized(icons) {
                icons[p] = b64
                while (icons.size > 500) { val k = icons.keys.first(); icons.remove(k) }
            }
            out.put(p, b64)
        }
        return out
    }

    fun invalidate() { cache = null }
}

// ====================== 1.4: قواعد الحظر من A2R Home ======================
object Rules {
    @Volatile var sites: Set<String> = emptySet()
    @Volatile var apps: Set<String> = emptySet()
    @Volatile var fbv = false
    @Volatile var hash = ""
    @Volatile var at = 0L
    @Volatile private var loaded = false
    @Volatile var hook: (() -> Unit)? = null // SiteService بيحدّث التطبيقات اللي بيتابعها

    fun load() {
        if (loaded) return
        loaded = true
        apply(Cfg.readJson("rules.json"), save = false)
    }

    /** بيتحقق من القواعد ويحفظها. بيرجّع البصمة اللي اتحفظت */
    fun apply(j: JSONObject, save: Boolean = true): String {
        val s = LinkedHashSet<String>(); val a = LinkedHashSet<String>()
        j.optJSONArray("sites")?.let { for (i in 0 until minOf(it.length(), 500)) { val d = Pure.normHost(it.optString(i).trim()); if (Pure.domainOk(d)) s.add(d) } }
        j.optJSONArray("apps")?.let { for (i in 0 until minOf(it.length(), 300)) { val p = it.optString(i).trim(); if (Pure.pkgOk(p)) a.add(p) } }
        sites = s; apps = a; fbv = j.optBoolean("fbv", false); hash = j.optString("h", ""); at = j.optLong("at", System.currentTimeMillis())
        if (save) {
            val o = JSONObject().put("sites", JSONArray(s.toList())).put("apps", JSONArray(a.toList())).put("fbv", fbv).put("h", hash).put("at", at)
            Cfg.writeJson("rules.json", o)
            hook?.invoke(); Ui.changed()
        }
        return hash
    }

    val empty: Boolean get() = sites.isEmpty() && apps.isEmpty() && !fbv
    fun json(): JSONObject = JSONObject().put("h", hash).put("sites", sites.size).put("apps", apps.size).put("fbv", fbv).put("at", at)
}

// ====================== الإعدادات والملفات ======================
object Cfg {
    lateinit var p: SharedPreferences
    lateinit var dir: File
    private val rnd = SecureRandom()

    fun init(c: Context) {
        if (::p.isInitialized) return
        p = c.applicationContext.getSharedPreferences("a2r_link", Context.MODE_PRIVATE)
        dir = c.applicationContext.filesDir
        if (p.getString("id", null) == null) p.edit().putString("id", hex(8)).apply()
        if (p.getString("code", null) == null) newCode()
        // 1.5.3: نقل الملفات بقى من غير ربط بالكود → نشيل بيانات ربط الأجهزة القريبة القديمة (ربط A2R Home زي ما هو)
        if (!p.getBoolean("peers_cleared_153", false)) p.edit().remove("peers").remove("ptokens").putBoolean("peers_cleared_153", true).apply()
    }

    fun hex(n: Int): String { val b = ByteArray(n); rnd.nextBytes(b); return b.joinToString("") { String.format("%02x", it) } }

    val id: String get() = p.getString("id", "") ?: ""
    var name: String
        get() = p.getString("name", null) ?: (Build.MANUFACTURER.replaceFirstChar { it.uppercase() } + " " + Build.MODEL)
        set(v) { p.edit().putString("name", v.trim().take(40)).apply() }
    val named: Boolean get() = !p.getString("name", null).isNullOrBlank()

    val code: String get() = p.getString("code", "") ?: ""
    fun newCode(): String { val c = String.format(Locale.ROOT, "%06d", rnd.nextInt(1_000_000)); p.edit().putString("code", c).apply(); return c }

    // التوكنات: token → اسم الجهاز اللي اتربط
    fun tokens(): JSONObject = try { JSONObject(p.getString("tokens", "{}") ?: "{}") } catch (e: Exception) { JSONObject() }
    fun addToken(dev: String): String { val t = hex(24); val o = tokens(); o.put(t, dev.take(40)); p.edit().putString("tokens", o.toString()).apply(); return t }
    fun removeToken(t: String) { val o = tokens(); o.remove(t); p.edit().putString("tokens", o.toString()).apply() }
    fun clearTokens() { p.edit().putString("tokens", "{}").apply() }
    fun tokenOk(t: String?): Boolean {
        if (t.isNullOrEmpty()) return false
        val o = tokens(); var ok = false
        for (k in o.keys()) if (Pure.safeEq(k, t)) ok = true
        return ok
    }

    // 1.5: توكنات الأجهزة اللي مربوطة لنقل الملفات بس — منفصلة عن توكنات A2R Home
    // (دي مبتفتحش /usage ولا /rules ولا /unpair — بتعرّف اسم المرسل في طلب الملف وبس)
    fun ptokens(): JSONObject = try { JSONObject(p.getString("ptokens", "{}") ?: "{}") } catch (e: Exception) { JSONObject() }
    fun putPToken(t: String, dev: String) { val o = ptokens(); o.put(t, dev.take(40)); p.edit().putString("ptokens", o.toString()).apply() }
    fun addPToken(dev: String): String { val t = hex(24); putPToken(t, dev); return t }

    // 1.5: الأجهزة اللي الجهاز ده يقدر يبعتلها ملفات: id → {host, port, name, token}
    fun peers(): JSONObject = try { JSONObject(p.getString("peers", "{}") ?: "{}") } catch (e: Exception) { JSONObject() }
    fun putPeer(id: String, host: String, port: Int, name: String, token: String) {
        val o = peers()
        o.put(id, JSONObject().put("host", host).put("port", port).put("name", name.take(40)).put("token", token).put("at", System.currentTimeMillis()))
        p.edit().putString("peers", o.toString()).apply()
    }
    fun removePeer(id: String) { val o = peers(); o.remove(id); p.edit().putString("peers", o.toString()).apply() }

    // قفل بعد 5 أكواد غلط
    @Volatile var bad = 0
    @Volatile var lockedUntil = 0L

    fun file(n: String) = File(dir, n)
    fun readJson(n: String): JSONObject = try { JSONObject(file(n).readText()) } catch (e: Exception) { JSONObject() }
    fun writeJson(n: String, o: JSONObject) {
        val f = file(n); val tmp = File(dir, "$n.tmp")
        tmp.writeText(o.toString()); if (!tmp.renameTo(f)) { f.delete(); tmp.renameTo(f) }
    }
}

// ====================== 1.6: الحماية ======================
// كلمة السر بتتحفظ «بصمة» بس (PBKDF2 + ملح عشوائي) — مش بتتحفظ نفسها. مفيش «نسيت كلمة السر»:
// لو اتنست، الحل الوحيد مسح بيانات Link أو مسحه وتثبيته تاني (وده بيلغي الربط مع A2R Home كمان).
object Prot {
    const val GRACE_MS = 2 * 60_000L   // بعد ما تفتح الإعدادات بكلمة السر: دقيقتين تقدر تدخل فيهم صفحات Link في إعدادات الموبايل
    const val ITER = 20_000
    @Volatile var lastUnlock = 0L

    val hasPass: Boolean get() = !Cfg.p.getString("pw_hash", null).isNullOrEmpty()
    val inGrace: Boolean get() = System.currentTimeMillis() - lastUnlock in 0 until GRACE_MS
    fun touch() { lastUnlock = System.currentTimeMillis() }
    fun lock() { lastUnlock = 0L }

    /** «قفل صفحات الإعدادات» — مقفولة من الأول */
    var guardOn: Boolean
        get() = Cfg.p.getBoolean("prot_guard", false)
        set(v) { Cfg.p.edit().putBoolean("prot_guard", v).apply(); Rules.hook?.invoke() }

    private fun algo(): String = if (Build.VERSION.SDK_INT >= 26) "PBKDF2WithHmacSHA256" else "PBKDF2WithHmacSHA1"
    private fun derive(pw: String, salt: ByteArray, iter: Int, alg: String): ByteArray {
        val spec = PBEKeySpec(pw.toCharArray(), salt, iter, 256)
        try { return SecretKeyFactory.getInstance(alg).generateSecret(spec).encoded } finally { spec.clearPassword() }
    }
    private fun b64(b: ByteArray) = android.util.Base64.encodeToString(b, android.util.Base64.NO_WRAP)
    private fun unb64(s: String?): ByteArray = try { android.util.Base64.decode(s ?: "", android.util.Base64.NO_WRAP) } catch (e: Exception) { ByteArray(0) }

    /** تقيلة شوية (PBKDF2) — تتنادى من Thread مش من الشاشة */
    fun setPass(pw: String) {
        val salt = ByteArray(16); SecureRandom().nextBytes(salt)
        val alg = algo()
        val h = derive(pw, salt, ITER, alg)
        Cfg.p.edit().putString("pw_hash", b64(h)).putString("pw_salt", b64(salt)).putString("pw_alg", alg).putInt("pw_iter", ITER)
            .putInt("pw_bad", 0).putLong("pw_lock", 0L).commit()
    }

    /** الوقت الباقي على القفل بعد محاولات غلط (مللي ثانية) */
    fun lockLeft(): Long = maxOf(0L, Cfg.p.getLong("pw_lock", 0L) - System.currentTimeMillis())

    /** تقيلة شوية — من Thread. true = صح */
    fun check(pw: String): Boolean {
        if (lockLeft() > 0) return false
        val want = unb64(Cfg.p.getString("pw_hash", null))
        val salt = unb64(Cfg.p.getString("pw_salt", null))
        if (want.isEmpty() || salt.isEmpty()) return false
        val got = try { derive(pw, salt, Cfg.p.getInt("pw_iter", ITER), Cfg.p.getString("pw_alg", null) ?: algo()) } catch (e: Exception) { ByteArray(0) }
        val ok = got.isNotEmpty() && MessageDigest.isEqual(got, want)
        if (ok) Cfg.p.edit().putInt("pw_bad", 0).putLong("pw_lock", 0L).apply()
        else {
            val bad = Cfg.p.getInt("pw_bad", 0) + 1
            val e = Cfg.p.edit().putInt("pw_bad", bad)
            // 5 غلط → دقيقة، كل 5 بعدهم الضعف (لحد نص ساعة)
            if (bad % 5 == 0) e.putLong("pw_lock", System.currentTimeMillis() + minOf(30 * 60_000L, 60_000L shl minOf(5, bad / 5 - 1)))
            e.apply()
        }
        return ok
    }

    fun adminComp(c: Context) = ComponentName(c, AdminReceiver::class.java)
    fun adminOn(c: Context): Boolean = try {
        (c.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager).isAdminActive(adminComp(c))
    } catch (e: Exception) { false }
    fun adminOff(c: Context) {
        try { (c.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager).removeActiveAdmin(adminComp(c)) } catch (e: Exception) {}
    }
}

/** «منع المسح»: طول ما ده شغال، أندرويد مش بيسمح يتمسح A2R Link غير لما يتقفل الأول (من إعدادات Link بكلمة السر) */
class AdminReceiver : DeviceAdminReceiver() {
    override fun onDisableRequested(context: Context, intent: Intent): CharSequence =
        "لو قفلت دي، A2R Link ممكن يتمسح من الجهاز. المفروض تتقفل من إعدادات A2R Link بكلمة السر."
    override fun onEnabled(context: Context, intent: Intent) { Ui.changed() }
    override fun onDisabled(context: Context, intent: Intent) {
        try { Cfg.init(context); Cfg.p.edit().putLong("admin_off_at", System.currentTimeMillis()).apply() } catch (e: Exception) {}
        Ui.changed()
    }
}

// ====================== المواقع (من تسهيل الاستخدام) ======================
object Sites {
    private val lock = Any()
    private var cur: JSONObject? = null   // الزيارة الحالية: t بداية، e آخر مرة اتشافت، h، b، us (روابط)
    private var lastFlush = 0L

    fun see(host: String, url: String?, browser: String, now: Long = System.currentTimeMillis()) = synchronized(lock) {
        val c = cur
        if (c != null && c.optString("b") == browser && Pure.sameVisit(c.optString("h"), c.optLong("e"), host, now)) {
            c.put("e", now)
            if (url != null) addUrl(c, url)
        } else {
            if (c != null) append(c)
            val n = JSONObject().put("t", now).put("e", now).put("h", host).put("b", browser)
            if (url != null) addUrl(n, url)
            cur = n
        }
        if (now - lastFlush > 60_000) { lastFlush = now; Cfg.writeJson("site_cur.json", cur ?: JSONObject()) }
    }

    private fun addUrl(o: JSONObject, url: String) {
        val a = o.optJSONArray("us") ?: JSONArray().also { o.put("us", it) }
        for (i in 0 until a.length()) if (a.optString(i) == url) return
        if (a.length() < 20) a.put(url.take(500))
    }

    private fun append(o: JSONObject) { try { Cfg.file("sites.jsonl").appendText(o.toString() + "\n") } catch (e: Exception) {} }

    fun flush() = synchronized(lock) { cur?.let { append(it) }; cur = null; Cfg.file("site_cur.json").delete() }

    /** كل الزيارات من وقت معين (القديمة + الحالية) */
    fun since(t: Long, max: Int = 6000): JSONArray = synchronized(lock) {
        val out = ArrayList<JSONObject>()
        try {
            val f = Cfg.file("sites.jsonl")
            if (f.exists()) f.forEachLine { l -> try { val o = JSONObject(l); if (o.optLong("e", o.optLong("t")) > t) out.add(o) } catch (e: Exception) {} }
        } catch (e: Exception) {}
        val c = cur ?: Cfg.readJson("site_cur.json").takeIf { it.has("h") }
        if (c != null && c.optLong("e") > t) out.add(c)
        val a = JSONArray(); for (o in out.takeLast(max)) a.put(o); a
    }

    fun prune() = synchronized(lock) {
        val f = Cfg.file("sites.jsonl"); if (!f.exists()) return@synchronized
        val cutT = System.currentTimeMillis() - KEEP_DAYS * DAY_MS
        val keep = StringBuilder()
        try { f.forEachLine { l -> try { if (JSONObject(l).optLong("t") >= cutT) keep.append(l).append('\n') } catch (e: Exception) {} } } catch (e: Exception) {}
        val tmp = Cfg.file("sites.tmp"); tmp.writeText(keep.toString()); if (!tmp.renameTo(f)) { f.delete(); tmp.renameTo(f) }
    }
}

// ====================== استهلاك النت ======================
object Usage {
    // ---- عدّادات TrafficStats (أندرويد 5–6 لكل تطبيق، وكل الأندرويدات لإجمالي الباقة كاحتياطي) ----
    /** نوع الشبكة دلوقتي: w واي فاي، m باقة، n مفيش */
    fun netType(c: Context): String {
        val cm = c.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        @Suppress("DEPRECATION") val ni = try { cm.activeNetworkInfo } catch (e: Exception) { null }
        @Suppress("DEPRECATION")
        return when {
            ni == null || !ni.isConnected -> "n"
            ni.type == ConnectivityManager.TYPE_WIFI || ni.type == ConnectivityManager.TYPE_ETHERNET -> "w"
            else -> "m"
        }
    }

    private val snapLock = Any()

    /** لقطة: الفرق من آخر لقطة بيتحسب على نوع الشبكة اللي كانت شغالة (بيتنادى كل 15 دقيقة + لما الشبكة تتغير) */
    fun snapshot(c: Context) = synchronized(snapLock) {
        val st = Cfg.readJson("traffic.json")
        val now = System.currentTimeMillis()
        val prevType = st.optString("type", netType(c)).let { if (it == "n") "w" else it }
        val days = st.optJSONObject("days") ?: JSONObject()
        val dk = Pure.dayKey(now)
        val day = days.optJSONObject(dk) ?: JSONObject()
        // إجمالي الجهاز
        val tot = TrafficStats.getTotalRxBytes() + TrafficStats.getTotalTxBytes()
        val mob = TrafficStats.getMobileRxBytes() + TrafficStats.getMobileTxBytes()
        val vpnTot = Speed.tunBytes(c)
        if (st.has("tot")) {
            // عدّاد الجهاز بيحسب النفق + الشبكة الحقيقية مع بعض وقت الـVPN — نخصم النفق علشان ميتحسبش مرتين
            val dVpn = if (st.has("vpn")) Pure.counterDelta(st.optLong("vpn"), vpnTot) else 0L
            val dT = (Pure.counterDelta(st.optLong("tot"), tot) - dVpn).coerceAtLeast(0)
            val dM = Pure.counterDelta(st.optLong("mob"), mob)
            day.put("dm", day.optLong("dm") + dM)
            day.put("dw", day.optLong("dw") + (dT - dM).coerceAtLeast(0))
        }
        st.put("tot", tot); st.put("mob", mob); st.put("vpn", vpnTot)
        // لكل تطبيق: أندرويد 5/6 بس (من أندرويد 7 TrafficStats بيرجع للتطبيق نفسه بس — بنستخدم NetworkStatsManager)
        if (Build.VERSION.SDK_INT < 24) {
            val last = st.optJSONObject("uids") ?: JSONObject()
            val now2 = JSONObject()
            val bucket = day.optJSONObject(prevType) ?: JSONObject()
            for (uid in allUids(c)) {
                val rx = TrafficStats.getUidRxBytes(uid); val tx = TrafficStats.getUidTxBytes(uid)
                if (rx < 0 || tx < 0) continue
                val v = rx + tx
                val k = uid.toString()
                if (last.has(k)) {
                    val d = Pure.counterDelta(last.optLong(k), v)
                    if (d > 0) bucket.put(k, bucket.optLong(k) + d)
                } else if (st.has("uids")) {
                    // تطبيق جديد اتسطب بعد آخر لقطة: كل اللي عدّه من وقت ما الجهاز فتح يتحسب
                    if (v > 0) bucket.put(k, bucket.optLong(k) + v)
                }
                now2.put(k, v)
            }
            day.put(prevType, bucket)
            st.put("uids", now2)
        }
        days.put(dk, day)
        // نمسح الأيام القديمة
        val cut = Pure.dayKey(now - KEEP_DAYS * DAY_MS)
        val old = ArrayList<String>(); for (k in days.keys()) if (k < cut) old.add(k); for (k in old) days.remove(k)
        st.put("days", days); st.put("type", netType(c)); st.put("t", now)
        Cfg.writeJson("traffic.json", st)
    }

    private fun allUids(c: Context): Set<Int> {
        val s = HashSet<Int>()
        try { for (a in c.packageManager.getInstalledApplications(0)) s.add(a.uid) } catch (e: Exception) {}
        return s
    }

    // ---- NetworkStatsManager (أندرويد 7+) ----
    private fun subscriber(c: Context): String? {
        if (Build.VERSION.SDK_INT >= 29) return null
        return try { (c.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager).subscriberId } catch (e: Exception) { null }
    }

    fun mobilePerAppOk(c: Context): Boolean = Build.VERSION.SDK_INT >= 29 || (Build.VERSION.SDK_INT >= 24 && try { subscriber(c) != null } catch (e: Exception) { false })

    private fun nsmDay(c: Context, type: Int, start: Long, end: Long): JSONObject? {
        val o = JSONObject()
        if (Build.VERSION.SDK_INT < 23) return null
        val nsm = c.getSystemService(Context.NETWORK_STATS_SERVICE) as NetworkStatsManager
        val sub = if (type == ConnectivityManager.TYPE_MOBILE) subscriber(c).also { if (it == null && Build.VERSION.SDK_INT < 29) return null } else null
        var ns: NetworkStats? = null
        try {
            ns = nsm.querySummary(type, sub, start, end)
            val b = NetworkStats.Bucket()
            while (ns.hasNextBucket()) {
                ns.getNextBucket(b)
                val v = b.rxBytes + b.txBytes
                if (v <= 0) continue
                val k = b.uid.toString()
                o.put(k, o.optLong(k) + v)
            }
        } catch (e: Exception) { return null } finally { try { ns?.close() } catch (e: Exception) {} }
        return o
    }

    /** استهلاك كل يوم لكل uid: {day: {"w":{uid:b}, "m":{uid:b}|null, "dw":b, "dm":b}} — الأيام القديمة متخزنة، النهارده وامبارح بيتحسبوا تاني */
    fun perDay(c: Context, days: Int): JSONObject {
        val out = JSONObject()
        val now = System.currentTimeMillis()
        val tr = Cfg.readJson("traffic.json").optJSONObject("days") ?: JSONObject()
        val cache = Cfg.readJson("nsm_cache.json")
        var start = Pure.dayStart(now)
        for (i in 0 until days) {
            if (i > 0) start = Pure.dayStart(start - 3_600_000L)
            val end = Pure.nextDay(start)
            val dk = Pure.dayKey(start)
            val d = JSONObject()
            val t = tr.optJSONObject(dk)
            if (t != null) { d.put("dw", t.optLong("dw")); d.put("dm", t.optLong("dm")) }
            if (Build.VERSION.SDK_INT >= 24 && Perm.usage(c)) {
                val cached = cache.optJSONObject(dk)
                if (cached != null && i >= 2) {
                    d.put("w", cached.optJSONObject("w")); if (cached.has("m")) d.put("m", cached.optJSONObject("m"))
                } else {
                    val w = nsmDay(c, ConnectivityManager.TYPE_WIFI, start, minOf(end, now))
                    val m = nsmDay(c, ConnectivityManager.TYPE_MOBILE, start, minOf(end, now))
                    if (w != null) d.put("w", w)
                    if (m != null) d.put("m", m)
                    if (i >= 1 && w != null) cache.put(dk, JSONObject().put("w", w).also { if (m != null) it.put("m", m) })
                }
            } else if (t != null) {
                t.optJSONObject("w")?.let { d.put("w", it) }
                t.optJSONObject("m")?.let { d.put("m", it) }
            }
            out.put(dk, d)
        }
        val cut = Pure.dayKey(now - KEEP_DAYS * DAY_MS)
        val old = ArrayList<String>(); for (k in cache.keys()) if (k < cut) old.add(k); for (k in old) cache.remove(k)
        try { Cfg.writeJson("nsm_cache.json", cache) } catch (e: Exception) {}
        return out
    }

    // ---- وقت الشاشة ----
    fun screenTime(c: Context, days: Int): JSONObject {
        val out = JSONObject()
        if (!Perm.usage(c)) return out
        val um = c.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
        val cache = Cfg.readJson("fg_cache.json")
        val now = System.currentTimeMillis()
        var start = Pure.dayStart(now)
        for (i in 0 until days) {
            if (i > 0) start = Pure.dayStart(start - 3_600_000L)
            val end = minOf(Pure.nextDay(start), now)
            val dk = Pure.dayKey(start)
            val cached = cache.optJSONObject(dk)
            if (cached != null && i >= 2) { out.put(dk, cached); continue }
            val ev = ArrayList<Triple<String, Int, Long>>()
            try {
                val q = um.queryEvents(start, end)
                val e = UsageEvents.Event()
                while (q.hasNextEvent()) {
                    q.getNextEvent(e)
                    val ty = e.eventType
                    if (ty == 1 || ty == 2 || ty == 16 || ty == 17) ev.add(Triple(e.packageName ?: "", ty, e.timeStamp))
                }
            } catch (x: Exception) {}
            val m = JSONObject()
            if (ev.isNotEmpty()) {
                for ((p, ms) in Pure.foregroundTimes(ev, start, end)) if (ms >= 30_000 && p != c.packageName) m.put(p, ms)
            } else if (i >= 2) {
                // الأحداث القديمة بتتمسح من النظام بعد كام يوم — نستخدم الإجمالي اليومي (تقريبي)
                try {
                    for (s in um.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, start, end)) {
                        if (s.firstTimeStamp >= start - 3_600_000L && s.lastTimeStamp <= end + 3_600_000L && s.totalTimeInForeground >= 30_000 && s.packageName != c.packageName)
                            m.put(s.packageName, maxOf(m.optLong(s.packageName), s.totalTimeInForeground))
                    }
                } catch (x: Exception) {}
            }
            out.put(dk, m)
            if (i >= 1 && m.length() > 0) cache.put(dk, m)
        }
        val cut = Pure.dayKey(now - KEEP_DAYS * DAY_MS)
        val old = ArrayList<String>(); for (k in cache.keys()) if (k < cut) old.add(k); for (k in old) cache.remove(k)
        try { Cfg.writeJson("fg_cache.json", cache) } catch (e: Exception) {}
        return out
    }

    // ---- أسماء التطبيقات ----
    private val labels = HashMap<String, String>()
    fun label(c: Context, pkg: String): String = labels.getOrPut(pkg) {
        try { c.packageManager.getApplicationLabel(c.packageManager.getApplicationInfo(pkg, 0)).toString() } catch (e: Exception) { pkg }
    }

    fun uidPkg(c: Context, uid: Int): Pair<String, String> = when (uid) {
        -4 -> Pair("#removed", "تطبيقات اتمسحت")
        -5 -> Pair("#tether", "مشاركة النت (هوت سبوت)")
        0 -> Pair("#root", "النظام (أساسي)")
        1000 -> Pair("android", "نظام أندرويد")
        else -> {
            val ps = try { c.packageManager.getPackagesForUid(uid) } catch (e: Exception) { null }
            if (ps.isNullOrEmpty()) {
                // لو الاسم مش باين: نجرب اسم الـ uid نفسه قبل ما نكتب الرقم
                val nm = try { c.packageManager.getNameForUid(uid) } catch (e: Exception) { null }
                when {
                    nm.isNullOrEmpty() -> Pair("#uid$uid", "تطبيق ($uid)")
                    nm.contains(':') -> Pair(nm.substringBefore(':'), "النظام")
                    else -> Pair(nm, label(c, nm))
                }
            }
            else { val p = ps.sorted().first(); Pair(p, if (ps.size > 1 && uid < 10000) "النظام" else label(c, p)) }
        }
    }

    /** الرد اللي A2R Home بياخده */
    fun report(c: Context, days: Int, sitesSince: Long): JSONObject {
        val nd = days.coerceIn(1, KEEP_DAYS)
        try { snapshot(c) } catch (e: Exception) {}
        val per = perDay(c, nd)
        val fg = screenTime(c, nd)
        val dayArr = JSONArray()
        val apps = JSONArray()
        val keys = ArrayList<String>(); for (k in per.keys()) keys.add(k); keys.sort()
        for (dk in keys) {
            val d = per.getJSONObject(dk)
            val w = d.optJSONObject("w"); val m = d.optJSONObject("m")
            val rows = HashMap<String, LongArray>() // pkg → [wifi, mobile, fg]
            val names = HashMap<String, String>()
            var sw = 0L; var sm = 0L
            if (w != null) for (k in w.keys()) { val (p, n) = uidPkg(c, k.toIntOrNull() ?: -1); names[p] = n; val v = w.optLong(k); rows.getOrPut(p) { LongArray(3) }[0] += v; sw += v }
            if (m != null) for (k in m.keys()) { val (p, n) = uidPkg(c, k.toIntOrNull() ?: -1); names[p] = n; val v = m.optLong(k); rows.getOrPut(p) { LongArray(3) }[1] += v; sm += v }
            val f = fg.optJSONObject(dk)
            if (f != null) for (p in f.keys()) { names.getOrPut(p) { label(c, p) }; rows.getOrPut(p) { LongArray(3) }[2] += f.optLong(p) }
            // الإجمالي: من التطبيقات لو متاحة، وإلا من عدّاد الجهاز
            val totW = if (w != null) sw else d.optLong("dw")
            val totM = if (m != null) sm else d.optLong("dm")
            dayArr.put(JSONObject().put("d", dk).put("w", totW).put("m", totM).put("appsM", m != null))
            for ((p, r) in rows) if (r[0] + r[1] >= 64 * 1024 || r[2] >= 60_000)
                apps.put(JSONObject().put("d", dk).put("p", p).put("n", names[p] ?: p).put("w", r[0]).put("m", r[1]).put("fg", r[2]))
        }
        return JSONObject()
            .put("a2r", "link").put("v", VERSION).put("id", Cfg.id).put("name", Cfg.name)
            .put("model", Build.MANUFACTURER + " " + Build.MODEL).put("sdk", Build.VERSION.SDK_INT)
            .put("now", System.currentTimeMillis())
            .put("perm", JSONObject().put("usage", Perm.usage(c)).put("access", Perm.access(c)).put("mobileApps", mobilePerAppOk(c)))
            .put("days", dayArr).put("apps", apps)
            .put("sites", Sites.since(sitesSince))
            .put("rules_h", run { Rules.load(); Rules.hash })
            .also { Speed.putFields(it) }
    }
}

// ====================== الصلاحيات ======================
object Perm {
    fun usage(c: Context): Boolean = try {
        val ops = c.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        @Suppress("DEPRECATION")
        val m = ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), c.packageName)
        if (m == AppOpsManager.MODE_DEFAULT) c.checkCallingOrSelfPermission(Manifest.permission.PACKAGE_USAGE_STATS) == PackageManager.PERMISSION_GRANTED
        else m == AppOpsManager.MODE_ALLOWED
    } catch (e: Exception) { false }

    fun access(c: Context): Boolean = try {
        val on = Settings.Secure.getString(c.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: ""
        val me = ComponentName(c, SiteService::class.java)
        on.split(':').any { ComponentName.unflattenFromString(it) == me }
    } catch (e: Exception) { false }

    // الإشعار الثابت مخفي؟ (القناة مقفولة أو إشعارات التطبيق كلها مقفولة) — الخدمة بتفضل شغالة في الحالتين
    fun runHidden(c: Context): Boolean {
        if (Build.VERSION.SDK_INT < 26) return false
        return try {
            val nm = c.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val off = nm.getNotificationChannel(LinkService.RUN_CH)?.importance == NotificationManager.IMPORTANCE_NONE
            off || !nm.areNotificationsEnabled()
        } catch (e: Exception) { false }
    }
    // 1.5.1: checkSelfPermission موجودة من أندرويد 6 بس — على 5/5.1 الصلاحيات بتتاخد وقت التثبيت (كانت بتوقّع التطبيق)
    fun has(c: Context, p: String): Boolean = Build.VERSION.SDK_INT < 23 || c.checkSelfPermission(p) == PackageManager.PERMISSION_GRANTED

    /** PF1: «السماح بالوصول لكل الملفات» مفعّل؟ (أندرويد 11+). قبل كده إذن التخزين العادي هو اللي بيحدد.
     *  SDK check + try علشان الكود يشتغل عادي حتى لو إذن MANAGE_EXTERNAL_STORAGE مش موجود في الـ manifest أصلًا */
    fun allFiles(c: Context): Boolean {
        if (Build.VERSION.SDK_INT >= 30) return try { Environment.isExternalStorageManager() } catch (e: Throwable) { false }
        return has(c, Manifest.permission.READ_EXTERNAL_STORAGE)
    }
    fun notif(c: Context): Boolean = Build.VERSION.SDK_INT < 33 || c.checkSelfPermission("android.permission.POST_NOTIFICATIONS") == PackageManager.PERMISSION_GRANTED
    fun battery(c: Context): Boolean = Build.VERSION.SDK_INT < 23 || (c.getSystemService(Context.POWER_SERVICE) as PowerManager).isIgnoringBatteryOptimizations(c.packageName)
}

// ====================== X2-PURE-BEGIN — نقل الملفات 2 (منطق صافي من غير أندرويد — عليه اختبارات) ======================
// بروتوكول 2 (1.7): طلب واحد لملفات كتير + قبول واحد، إلغاء من الطرفين، كمّل من مكانه، فولدر كامل، «اقبل دايمًا»، طابور طلبات.
//   POST /x2/offer   {from, fid, files:[{n, r, s, fp}], tt?}            ← رد على طول {id, pk, state}
//   GET  /x2/status?id&pk                                               ← {state, pos, left, key?, have:[..], trust?}
//   POST /x2/data?id&key&i&off   (البايتات من off لحد آخر الملف i)     ← لازم off = اللي وصل عند المستقبل
//   POST /x2/cancel?id&pk                                               ← المرسل لغى
// «اقبل دايمًا» مربوطة بـ id الجهاز المرسل الثابت (fid) + سر (tt) بيتعمل وقت أول قبول — مش بالاسم ولا بالـ IP.
// الأجهزة القديمة (1.6.x) لسه بتتكلم /file/offer و /file — المرسل بيعرف الفرق من حقل xv في /hello.
object XP {
    const val XV = 2
    const val CAPS = "multi,cancel,resume,folder,trust,queue"
    const val MAX_FILES = 2000
    // كان 8 جيجا: ملف 8.43 جيجا (ISO) كان بيترفض من أول الطلب (bad_size) قبل أي بايت — الحد دلوقتي 1 تيرا، وكل الأحجام Long أصلًا
    const val MAX_FILE = 1024L * 1024 * 1024 * 1024
    const val MAX_BODY = 512 * 1024
    const val ASK_MS = 100_000L        // الطلب بيترفض لوحده بعد 100 ثانية من غير رد
    const val V1_HOLD_MS = 100_000L    // الجهاز القديم بيستنى الرد على نفس الاتصال (115 ثانية) — لازم نرد قبلها
    const val QUEUE_MS = 10 * 60_000L  // أقصى وقت في الطابور
    const val IDLE_MS = 30 * 60_000L   // طلب مقبول ومفيش بايتات بقاله 30 دقيقة = خلص
    const val GONE_MS = 30_000L        // المرسل بطّل يسأل وهو مستني = مشي
    const val KEEP_MS = 3 * 60_000L    // الطلبات اللي خلصت بتفضل 3 دقايق علشان المرسل يعرف النتيجة
    const val MAX_WAITING = 12
    private val rnd = java.security.SecureRandom()

    fun hex(n: Int): String { val b = ByteArray(n); rnd.nextBytes(b); return b.joinToString("") { String.format("%02x", it) } }
    private fun dig(alg: String, s: String): String =
        MessageDigest.getInstance(alg).digest(s.toByteArray(Charsets.UTF_8)).joinToString("") { String.format("%02x", it) }
    fun sha1(s: String) = dig("SHA-1", s)
    fun sha256(s: String) = dig("SHA-256", s)
    fun safeEq(a: String, b: String): Boolean = MessageDigest.isEqual(a.toByteArray(), b.toByteArray())

    private val BAD_CH = Regex("[\\x00-\\x1f\\x7f\"*:|<>?\\\\/]")

    /** اسم ملف آمن (من غير مسار) */
    fun cleanName(n0: String?): String {
        var n = (n0 ?: "").replace('\\', '/').substringAfterLast('/').replace(BAD_CH, "").trim().trim('.').trim()
        if (n.isEmpty()) n = "file"
        if (n.length > 90) {
            val dot = n.lastIndexOf('.')
            n = if (dot > 0 && n.length - dot < 12) n.take(90 - (n.length - dot)) + n.substring(dot) else n.take(90)
        }
        return n
    }

    /** مسار الفولدر جوه Download/A2R: «..» = مرفوض (null)، «.» والفاضي بيتشالوا، 8 مستويات و200 حرف بالكتير */
    fun cleanRel(r0: String?): String? {
        if (r0.isNullOrEmpty()) return ""
        if (r0.length > 1000) return null
        val out = ArrayList<String>()
        for (raw in r0.replace('\\', '/').split('/')) {
            val t = raw.trim()
            if (t.isEmpty() || t == ".") continue
            if (t.replace(" ", "").all { it == '.' } && t.contains("..")) return null
            var s = t.replace(BAD_CH, "").trim().trim('.').trim()
            if (s.isEmpty()) continue
            if (s.length > 60) s = s.take(60).trim()
            out.add(s)
        }
        if (out.size > 8) return null
        val j = out.joinToString("/")
        return if (j.length > 200) null else j
    }

    fun cleanFrom(s: String?): String = (s ?: "").replace(Regex("[\\x00-\\x1f\\x7f]"), " ").trim().take(30).ifEmpty { "جهاز" }
    fun cleanId(s: String?): String { val t = (s ?: "").trim(); return if (t.matches(Regex("[0-9A-Za-z_-]{4,64}"))) t else "" }

    fun partKey(fid: String, rel: String, name: String, size: Long, fp: String) = sha1("$fid|$rel|$name|$size|$fp")

    fun fmtBytes(b: Long): String = when {
        b < 1024 -> "$b B"
        b < 1024L * 1024 -> String.format(Locale.ROOT, "%.1f KB", b / 1024.0)
        b < 1024L * 1024 * 1024 -> String.format(Locale.ROOT, "%.1f MB", b / 1048576.0)
        b < 1024L * 1024 * 1024 * 1024 -> String.format(Locale.ROOT, "%.2f GB", b / 1073741824.0)
        else -> String.format(Locale.ROOT, "%.2f TB", b / 1099511627776.0)
    }
    fun fmtSpeed(bps: Double): String = if (bps <= 0) "—" else fmtBytes(bps.toLong()) + "/s"
    fun fmtEta(sec: Long): String {
        if (sec < 0) return "--:--"
        val s = minOf(sec, 359_999L)
        return if (s >= 3600) String.format(Locale.ROOT, "%d:%02d:%02d", s / 3600, (s / 60) % 60, s % 60) else String.format(Locale.ROOT, "%02d:%02d", s / 60, s % 60)
    }

    /** تصنيف استثناء الشبكة لكود ثابت يتعرض للمستخدم — قبل كده كان بيتبتلع ويرجع null بس */
    fun netErr(e: Throwable): String {
        val m = (e.message ?: "").lowercase(Locale.ROOT)
        return when (e) {
            is java.net.SocketTimeoutException -> if ("connect" in m) "connect_timeout" else "read_timeout"
            is java.net.ConnectException -> "refused"
            is java.net.UnknownHostException, is java.net.NoRouteToHostException -> "unreachable"
            is java.io.EOFException -> "reset"
            is java.net.SocketException -> if ("reset" in m || "broken pipe" in m || "abort" in m || "closed" in m) "reset" else "socket"
            else -> "io"
        }
    }

    /** سبب الفشل بالعربي — كل كود بييجي من المرسل أو من رد الجهاز التاني له معنى معروض، مفيش «اتقطع» وخلاص */
    fun errAr(err: String): String {
        if (err.isEmpty()) return "سبب غير معروف"
        if ("bad_size" in err) return "الجهاز التاني رفض حجم الملف — نسخته فيها حد لحجم الملف، حدّثه لآخر نسخة وجرّب تاني"
        if ("save_failed" in err) return "الجهاز التاني معرفش يحفظ الملف — يمكن المساحة خلصت عنده"
        return when (err) {
            "too_big_local" -> "الملف أكبر من الحد المسموح (1 تيرا)"
            "no_storage_perm" -> "الجهاز التاني محتاج إذن حفظ الملفات"
            "no_source" -> "الملف مبقاش ينفع يتقري من الجهاز ده"
            "file_changed" -> "الملف اتغيّر أو صغّر أثناء النقل"
            "gone" -> "الطلب مبقاش موجود عند الجهاز التاني — ابعته من الأول"
            "queue_full", "busy" -> "الجهاز التاني مشغول / عنده طلبات مستنية — جرّب بعد شوية"
            "rejected" -> "اترفض من الجهاز التاني"
            "accept_timeout", "no_answer" -> "مردّش في الوقت المحدد"
            "refused" -> "الجهاز التاني رفض الاتصال — البرنامج مقفول عنده أو الاتصال محجوب"
            "connect_timeout" -> "معرفش يوصل للجهاز التاني — اتأكد إنه مفتوح وعلى نفس الواي فاي"
            "read_timeout" -> "الجهاز التاني مردّش في الوقت المحدد"
            "unreachable" -> "الجهاز التاني مش باين على الشبكة"
            "reset" -> "الاتصال اتقطع من ناحية الجهاز التاني"
            "socket", "io" -> "مشكلة في الاتصال بالجهاز التاني"
            "stall" -> "النقل علّق ومفيش تقدم — الاتصال وقف"
            "no_reply", "net" -> "مفيش رد من الجهاز التاني — اتأكد إنه مفتوح وعلى نفس الواي فاي"
            "empty" -> "ملف فاضي"
            "cancelled" -> "اتلغى"
            else -> {
                val mm = Regex("""^(?:offer|http)_(\d+)(?::(.+))?$""").find(err)
                if (mm != null) "الجهاز التاني رد بخطأ " + mm.groupValues[1] + (if (mm.groupValues[2].isNotEmpty()) " (" + mm.groupValues[2] + ")" else "")
                else "سبب غير معروف: $err"
            }
        }
    }

    /** مكان الاستكمال الآمن: عمره ما يبقى سالب ولا أكبر من حجم الملف (Long من أوله لآخره) */
    fun resumeOff(have: Long, size: Long): Long = have.coerceIn(0L, maxOf(0L, size))
    /** حجم القطعة الجاية من غير ما يعدّي اللي فاضل ولا حجم البافر */
    fun chunkLen(left: Long, buf: Int): Int = if (left <= 0) 0 else minOf(buf.toLong(), left).toInt()
    fun pct(got: Long, total: Long): Int = if (total <= 0) 0 else (got.coerceIn(0L, total) * 100 / total).toInt()

    fun dec(s: String): String = try { java.net.URLDecoder.decode(s, "UTF-8") } catch (e: Exception) { s }
    fun enc(s: String): String = try { java.net.URLEncoder.encode(s, "UTF-8").replace("+", "%20") } catch (e: Exception) { s }

    class Req(val method: String, val target: String, val path: String, val q: Map<String, String>, val headers: Map<String, String>, val len: Long)

    private fun readLine(i: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = i.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) return sb.toString().trimEnd('\r')
            sb.append(b.toChar())
            if (sb.length > 8192) return null
        }
    }

    /** أول سطر + الهيدرز (الطلب نفسه بيتقرا بعدين) */
    fun readHead(i: InputStream): Req? {
        val first = readLine(i) ?: return null
        val parts = first.split(' ')
        if (parts.size < 2) return null
        val headers = HashMap<String, String>()
        var count = 0
        while (true) {
            val l = readLine(i) ?: break
            if (l.isEmpty()) break
            if (++count > 100) return null
            val j = l.indexOf(':'); if (j > 0) headers[l.substring(0, j).trim().lowercase(Locale.ROOT)] = l.substring(j + 1).trim()
        }
        val target = parts[1]
        val path = target.substringBefore('?')
        val q = HashMap<String, String>()
        if (target.contains('?')) for (kv in target.substringAfter('?').split('&')) { val a = kv.split('=', limit = 2); if (a.size == 2) q[dec(a[0])] = dec(a[1]) }
        return Req(parts[0], target, path, q, headers, headers["content-length"]?.toLongOrNull() ?: 0L)
    }

    fun resp(code: Int, j: JSONObject): ByteArray {
        val b = j.toString().toByteArray(Charsets.UTF_8)
        val st = when (code) { 200 -> "OK"; 400 -> "Bad Request"; 401 -> "Unauthorized"; 403 -> "Forbidden"; 404 -> "Not Found"; 405 -> "Method Not Allowed"; 409 -> "Conflict"; 413 -> "Too Large"; 503 -> "Service Unavailable"; else -> "Error" }
        val h = "HTTP/1.1 $code $st\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ${b.size}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        return h.toByteArray() + b
    }

    fun readBody(i: InputStream, n: Int): ByteArray {
        val body = ByteArray(n); var got = 0
        while (got < n) { val r = i.read(body, got, n - got); if (r < 0) break; got += r }
        return if (got == n) body else body.copyOf(got)
    }
}

/** ملف جوه طلب وارد */
class XFile(val n: String, val r: String, val s: Long, val fp: String) {
    var pk = ""
    @Volatile var have = 0L
    @Volatile var done = false
    @Volatile var savedName = ""
    @Volatile var uri = ""
}

/** الحفظ (أندرويد: MediaStore في Download/A2R — الاختبارات: فولدر عادي). الملف الناقص بيفضل علشان «كمّل» */
interface XStore {
    fun partSize(pk: String): Long                    // -1 = مفيش جزء محفوظ
    fun open(pk: String, f: XFile, off: Long): OutputStream  // الكتابة من off (اللي بعده بيتشال)
    fun finish(pk: String, f: XFile): Pair<String, String>   // (الاسم النهائي، uri)
    fun drop(pk: String)
    fun canWrite(): Boolean
}

interface XHost {
    fun now(): Long
    fun changed()
    fun ask(o: XIn)
    fun progress(o: XIn)
    fun finished(o: XIn)
    fun trusted(): JSONObject
    fun saveTrusted(o: JSONObject)
}

/** طلب وارد */
class XIn(val id: String, val pk: String, val key: String, val fid: String, val from: String, val ip: String,
          val files: List<XFile>, val v1: Boolean, val created: Long) {
    @Volatile var state = "queued"   // queued, asking, accepted, rejected, expired, cancelled, done, failed
    @Volatile var askAt = 0L
    @Volatile var lastSeen = created
    @Volatile var trustTok: String? = null
    @Volatile var auto = false
    @Volatile var busy = false
    @Volatile var cancelFlag = false
    @Volatile var endAt = 0L
    @Volatile var why = ""
    @Volatile var startAt = 0L
    @Volatile var speed = 0.0
    @Volatile var startGot = 0L
    private var lastB = -1L
    private var lastT = 0L
    val total: Long = files.fold(0L) { a, f -> a + f.s }
    val latch = CountDownLatch(1)
    fun got(): Long = files.fold(0L) { a, f -> a + minOf(f.have, f.s) }
    fun doneCount(): Int = files.count { it.done }
    fun deadline(): Long = if (v1) minOf(askAt + XP.ASK_MS, created + XP.V1_HOLD_MS) else askAt + XP.ASK_MS
    fun waiting() = state == "queued" || state == "asking"
    fun ended() = state != "queued" && state != "asking" && state != "accepted"
    fun rate(now: Long) {
        val g = got()
        if (lastB < 0) { lastB = g; lastT = now; return }
        val dt = now - lastT
        if (dt >= 500) { val inst = (g - lastB) * 1000.0 / dt; speed = if (speed <= 0) inst else speed * 0.6 + inst * 0.4; lastB = g; lastT = now }
    }
    fun etaSec(): Long = if (speed <= 1) -1 else ((total - got()) / speed).toLong()
}

/** المستقبل: الطابور + القرار + استقبال البايتات */
class XRecv(val store: XStore, val host: XHost) {
    private val lock = Any()
    private val list = ArrayList<XIn>()

    fun snapshot(): List<XIn> = synchronized(lock) { ArrayList(list) }
    fun asking(): XIn? = synchronized(lock) { list.firstOrNull { it.state == "asking" } }
    fun get(id: String): XIn? = synchronized(lock) { list.firstOrNull { it.id == id } }
    fun queuedCount(): Int = synchronized(lock) { list.count { it.state == "queued" } }

    private fun err(code: Int, e: String) = Pair(code, JSONObject().put("error", e))

    /** /x2/offer */
    fun offer(j: JSONObject, ip: String): Pair<Int, JSONObject> {
        val fa = j.optJSONArray("files") ?: return err(400, "bad_files")
        if (fa.length() == 0 || fa.length() > XP.MAX_FILES) return err(400, "bad_files")
        val fid = XP.cleanId(j.optString("fid"))
        val files = ArrayList<XFile>()
        val seen = HashSet<String>()
        for (k in 0 until fa.length()) {
            val f = fa.optJSONObject(k) ?: return err(400, "bad_files")
            val s = f.optLong("s", -1)
            if (s < 0 || s > XP.MAX_FILE) return err(400, "bad_size")
            val r = XP.cleanRel(f.optString("r", "")) ?: return err(400, "bad_path")
            val n = XP.cleanName(f.optString("n"))
            val xf = XFile(n, r, s, f.optString("fp").take(64))
            var pk = XP.partKey(fid.ifEmpty { "anon-" + ip }, r, n, s, xf.fp)
            if (fid.isEmpty()) pk = XP.sha1(pk + XP.hex(4)) // من غير id ثابت: مفيش كمّل بين طلبين
            while (!seen.add(pk)) pk = XP.sha1(pk + "#")
            xf.pk = pk
            files.add(xf)
        }
        val now = host.now()
        val o = XIn(XP.hex(6), XP.hex(12), XP.hex(16), fid, XP.cleanFrom(j.optString("from")), ip, files, false, now)
        val tt = j.optString("tt")
        val tr = if (fid.isNotEmpty()) host.trusted().optJSONObject(fid) else null
        if (tr != null && tt.length >= 16 && XP.safeEq(tr.optString("h"), XP.sha256(tt))) { o.auto = true; accept(o, now) }
        synchronized(lock) {
            if (!o.auto && list.count { it.waiting() } >= XP.MAX_WAITING) return err(503, "queue_full")
            list.add(o)
        }
        tick()
        return Pair(200, JSONObject().put("id", o.id).put("pk", o.pk).put("state", o.state).put("xv", XP.XV))
    }

    /** طلب من جهاز قديم (1.6.x): ملف واحد، والرد بيستنى القرار على نفس الاتصال */
    fun offerV1(from: String, name: String, size: Long, ip: String): XIn? {
        val now = host.now()
        val f = XFile(XP.cleanName(name), "", size, "")
        f.pk = "v1-" + XP.hex(10)
        val o = XIn(XP.hex(6), XP.hex(12), XP.hex(12), "", from, ip, listOf(f), true, now)
        synchronized(lock) {
            if (list.count { it.waiting() } >= XP.MAX_WAITING) return null
            list.add(o)
        }
        tick()
        while (o.waiting()) {
            try { o.latch.await(1000, TimeUnit.MILLISECONDS) } catch (e: Exception) {}
            tick()
        }
        return o
    }

    private fun accept(o: XIn, now: Long) {
        for (f in o.files) {
            val ps = if (o.v1) -1 else store.partSize(f.pk)
            if (ps > f.s) { store.drop(f.pk); f.have = 0 } else f.have = maxOf(0L, ps)
            // ملف فاضي (0 بايت): مفيش بايتات هتيجي — بيتعمل على طول
            if (f.s == 0L && !f.done) try { store.open(f.pk, f, 0).close(); val (nm, u) = store.finish(f.pk, f); f.savedName = nm; f.uri = u; f.done = true } catch (e: Exception) {}
            // الملف وصل كامل في محاولة قبل كده: المرسل هيعتبره خلص ومش هيبعت بايتات،
            // فلازم يتختم هنا على طول وإلا الحالة تفضل «مستني» والملف موجود أصلًا
            if (f.s > 0 && f.have >= f.s && !f.done) try { val (nm, u) = store.finish(f.pk, f); f.savedName = nm; f.uri = u; f.done = true } catch (e: Exception) {}
        }
        o.state = "accepted"; o.lastSeen = now
        o.startGot = o.got()
    }

    /** قرار المستقبل */
    fun decide(id: String, yes: Boolean, trust: Boolean = false): Boolean {
        val o = get(id) ?: return false
        val now = host.now()
        synchronized(lock) {
            if (o.state != "asking" && o.state != "queued") return false
            if (yes) {
                accept(o, now)
                if (trust && o.fid.isNotEmpty() && !o.v1) {
                    val tok = XP.hex(24)
                    val t = host.trusted()
                    t.put(o.fid, JSONObject().put("n", o.from).put("h", XP.sha256(tok)).put("at", now))
                    host.saveTrusted(t)
                    o.trustTok = tok
                }
            } else { o.state = "rejected"; o.endAt = now }
        }
        o.latch.countDown()
        if (!yes) host.finished(o)
        tick()
        host.changed()
        return true
    }

    /** /x2/status */
    fun status(id: String, pk: String, ip: String): Pair<Int, JSONObject> {
        val o = get(id) ?: return err(404, "gone")
        if (!XP.safeEq(o.pk, pk) || o.ip != ip) return err(403, "bad_key")
        o.lastSeen = host.now()
        tick()
        val r = JSONObject().put("state", o.state)
        if (o.state == "queued") r.put("pos", synchronized(lock) { list.filter { it.waiting() }.indexOf(o) })
        if (o.state == "asking") r.put("left", maxOf(0L, o.deadline() - host.now()))
        if (o.state == "accepted" || o.state == "done") {
            r.put("key", o.key)
            val h = JSONArray(); for (f in o.files) h.put(if (f.done) f.s else f.have); r.put("have", h)
            o.trustTok?.let { r.put("trust", it) }
            if (o.auto) r.put("auto", true)
        }
        if (o.why.isNotEmpty()) r.put("why", o.why)
        return Pair(200, r)
    }

    /** /x2/data و /file القديمة: البايتات بتتكتب على التخزين على طول (مش في الذاكرة) */
    fun data(id: String, key: String, i: Int, off: Long, ip: String, inp: InputStream, len: Long): Pair<Int, JSONObject> {
        val o = get(id) ?: return err(404, "gone")
        if (o.ip != ip || !XP.safeEq(o.key, key)) return err(403, "no_offer")
        if (o.state != "accepted") return Pair(409, JSONObject().put("error", "state").put("state", o.state))
        val f = o.files.getOrNull(i) ?: return err(400, "bad_index")
        if (f.done) return Pair(200, JSONObject().put("ok", true).put("have", f.s).put("done", true))
        if (off != f.have) return Pair(409, JSONObject().put("error", "offset").put("have", f.have))
        if (len < 0 || len > f.s - off || (o.v1 && len != f.s)) return err(400, "bad_length")
        if (!store.canWrite()) return err(403, "no_storage_perm")
        synchronized(lock) { if (o.busy) return err(409, "busy"); o.busy = true }
        var out: OutputStream? = null
        try {
            val now0 = host.now()
            if (o.startAt == 0L) o.startAt = now0
            o.lastSeen = now0
            o.trustTok = null // اتسلّم مع المفتاح
            // كتابة مبفّرة 1MB: الكتابة على MediaStore/FUSE بقطع صغيرة كانت بتخنق السرعة
            out = BufferedOutputStream(store.open(f.pk, f, off), 1024 * 1024)
            val buf = ByteArray(1024 * 1024)
            var got = 0L
            var lastP = 0L
            while (got < len) {
                if (o.cancelFlag) throw java.io.IOException("cancelled")
                val r = inp.read(buf, 0, minOf(buf.size.toLong(), len - got).toInt())
                if (r < 0) break
                out.write(buf, 0, r)
                got += r
                f.have = off + got
                val now = host.now()
                o.lastSeen = now
                if (now - lastP >= 500) { lastP = now; o.rate(now); host.progress(o) }
            }
            out.close(); out = null
            if (got < len) {
                if (o.v1) { store.drop(f.pk); f.have = 0; fail(o, "short") }
                return err(400, "short")
            }
            if (f.have == f.s) {
                val (nm, u) = store.finish(f.pk, f)
                f.savedName = nm; f.uri = u; f.done = true
                if (o.files.all { it.done }) { o.state = "done"; o.endAt = host.now(); host.finished(o) }
            }
            o.rate(host.now()); host.progress(o)
            return Pair(200, JSONObject().put("ok", true).put("have", f.have).put("done", f.done).put("name", f.savedName))
        } catch (e: Exception) {
            try { out?.close() } catch (x: Exception) {}
            if (o.cancelFlag) return Pair(409, JSONObject().put("error", "state").put("state", "cancelled"))
            if (o.v1) { store.drop(f.pk); f.have = 0; fail(o, "io") }
            return err(500, "save_failed")
        } finally {
            o.busy = false
            if (o.cancelFlag) dropParts(o)
            host.changed()
        }
    }

    private fun fail(o: XIn, why: String) { if (!o.ended()) { o.state = "failed"; o.why = why; o.endAt = host.now(); host.finished(o) } }

    private fun dropParts(o: XIn) { for (f in o.files) if (!f.done) { try { store.drop(f.pk) } catch (e: Exception) {}; f.have = 0 } }

    /** إلغاء: by = "sender" (من /x2/cancel) أو "me" (المستقبل) */
    fun cancel(id: String, by: String, pk: String? = null, ip: String? = null): Pair<Int, JSONObject> {
        val o = get(id) ?: return err(404, "gone")
        if (pk != null && (!XP.safeEq(o.pk, pk) || o.ip != ip)) return err(403, "bad_key")
        if (!o.ended()) {
            o.cancelFlag = true
            o.state = "cancelled"; o.why = by; o.endAt = host.now()
            o.latch.countDown()
            if (!o.busy) dropParts(o)
            host.finished(o)
        }
        tick(); host.changed()
        return Pair(200, JSONObject().put("ok", true).put("state", o.state))
    }

    /** الطابور والمواعيد — كل ثانية تقريبًا وكل طلب */
    fun tick() {
        val now = host.now()
        var newAsk: XIn? = null
        val ended = ArrayList<XIn>()
        synchronized(lock) {
            for (o in list) {
                when (o.state) {
                    "queued" -> when {
                        !o.v1 && now - o.lastSeen > XP.GONE_MS -> { o.state = "cancelled"; o.why = "sender_gone" }
                        now - o.created > XP.QUEUE_MS -> o.state = "expired"
                        o.v1 && now - o.created > XP.V1_HOLD_MS -> { o.state = "expired"; o.why = "busy" }
                    }
                    "asking" -> when {
                        !o.v1 && now - o.lastSeen > XP.GONE_MS -> { o.state = "cancelled"; o.why = "sender_gone" }
                        now >= o.deadline() -> { o.state = "expired"; o.why = "no_answer" }
                    }
                    "accepted" -> if (!o.busy && o.files.all { it.done }) o.state = "done"
                        else if (!o.busy && now - o.lastSeen > XP.IDLE_MS) { o.state = "expired"; o.why = "idle" }
                }
                if (o.ended() && o.endAt == 0L) { o.endAt = now; o.latch.countDown(); ended.add(o) }
            }
            list.removeAll { it.ended() && now - it.endAt > XP.KEEP_MS }
            if (list.none { it.state == "asking" }) {
                val q = list.firstOrNull { it.state == "queued" }
                if (q != null) { q.state = "asking"; q.askAt = now; newAsk = q }
            }
        }
        for (o in ended) host.finished(o)
        newAsk?.let { host.ask(it); host.changed() }
        if (ended.isNotEmpty()) host.changed()
    }
}

/** مسارات نقل الملفات (السيرفر الحقيقي والاختبارات بيستخدموا نفس الكود). بترجع false لو المسار مش بتاعها */
object XRoutes {
    fun isUpload(r: XP.Req) = r.method == "POST" && (r.path == "/file" || r.path == "/x2/data")

    fun handle(rx: XRecv, r: XP.Req, inp: InputStream, out: OutputStream, ip: String, fromSuffix: Boolean = true): Boolean {
        fun send(p: Pair<Int, JSONObject>) { out.write(XP.resp(p.first, p.second)); out.flush() }
        when (r.path) {
            "/x2/offer" -> {
                if (r.method != "POST") { send(Pair(405, JSONObject().put("error", "method"))); return true }
                if (r.len <= 0 || r.len > XP.MAX_BODY) { send(Pair(413, JSONObject().put("error", "too_big"))); return true }
                val j = try { JSONObject(String(XP.readBody(inp, r.len.toInt()), Charsets.UTF_8)) } catch (e: Exception) { null }
                send(if (j == null) Pair(400, JSONObject().put("error", "bad_json")) else rx.offer(j, ip))
            }
            "/x2/status" -> send(rx.status(r.q["id"] ?: "", r.q["pk"] ?: "", ip))
            "/x2/cancel" -> send(rx.cancel(r.q["id"] ?: "", "sender", r.q["pk"] ?: "", ip))
            "/x2/data" -> {
                val i = r.q["i"]?.toIntOrNull() ?: -1
                val off = r.q["off"]?.toLongOrNull() ?: -1L
                if (r.method != "POST" || i < 0 || off < 0) { send(Pair(400, JSONObject().put("error", "bad_req"))); return true }
                send(rx.data(r.q["id"] ?: "", r.q["key"] ?: "", i, off, ip, inp, r.len))
            }
            "/file/offer" -> {
                if (r.method != "POST" || r.len > 64 * 1024) { send(Pair(400, JSONObject().put("error", "bad_req"))); return true }
                val j = try { JSONObject(String(XP.readBody(inp, r.len.toInt()), Charsets.UTF_8)) } catch (e: Exception) { JSONObject() }
                val size = j.optLong("size", -1)
                if (size <= 0 || size > XP.MAX_FILE) { send(Pair(400, JSONObject().put("error", "bad_size"))); return true }
                var from = XP.cleanFrom(j.optString("from"))
                if (fromSuffix && ip.isNotEmpty()) from = "$from ($ip)"
                val o = rx.offerV1(from, j.optString("name"), size, ip)
                when {
                    o == null || (o.state == "expired" && o.why == "busy") -> send(Pair(409, JSONObject().put("error", "busy")))
                    o.state == "accepted" -> send(Pair(200, JSONObject().put("accept", true).put("id", o.id).put("key", o.key)))
                    else -> send(Pair(200, JSONObject().put("accept", false)))
                }
            }
            "/file" -> {
                if (r.method != "POST") return false
                if (r.len <= 0 || r.len > XP.MAX_FILE) { send(Pair(411, JSONObject().put("error", "bad_length"))); return true }
                val p = rx.data(r.q["id"] ?: "", r.q["key"] ?: "", 0, 0, ip, inp, r.len)
                send(if (p.first == 403 && p.second.optString("error") == "no_offer") p
                     else if (p.first == 200) Pair(200, JSONObject().put("ok", true).put("name", p.second.optString("name")))
                     else if (p.first == 400 && p.second.optString("error") == "bad_length") Pair(400, JSONObject().put("error", "size_mismatch"))
                     else p)
            }
            else -> return false
        }
        return true
    }
}

/** ملف هيتبعت */
interface XSrc {
    val n: String; val r: String; val s: Long; val fp: String
    fun open(): InputStream
    /** فتح من مكان الاستكمال — الافتراضي تخطّي بالقراية، والتنفيذات اللي تقدر تعمل seek بتعدّيه (مهم لملف 8 جيجا+) */
    fun openAt(off: Long): InputStream {
        val inp = open()
        if (off <= 0) return inp
        var left = off
        val buf = ByteArray(256 * 1024)
        while (left > 0) {
            val k = try { inp.skip(left) } catch (e: Exception) { 0L }
            if (k > 0) { left -= k; continue }
            val r = inp.read(buf, 0, XP.chunkLen(left, buf.size))
            if (r < 0) { try { inp.close() } catch (e: Exception) {}; throw java.io.IOException("file_shrank") }
            left -= r
        }
        return inp
    }
}

class XPeer(val id: String, val name: String, val host: String, val port: Int, val xv: Int, val kind: String) {
    fun json(): JSONObject = JSONObject().put("id", id).put("name", name).put("host", host).put("port", port).put("xv", xv).put("kind", kind)
    companion object {
        fun of(j: JSONObject?): XPeer? {
            j ?: return null
            val h = j.optString("host"); if (h.isEmpty()) return null
            return XPeer(j.optString("id"), j.optString("name", "جهاز"), h, j.optInt("port", 47810), j.optInt("xv", 0), j.optString("kind", "link"))
        }
        /** رد /hello أو UDP → جهاز (null = مش جهاز بيستقبل ملفات) */
        fun fromHello(j: JSONObject, host: String, myId: String): XPeer? {
            val a = j.optString("a2r")
            if (a != "link" && a != "pc") return null
            val id = j.optString("id")
            if (id.isEmpty() || id == myId) return null
            if (a == "pc" && j.optInt("xv", 0) < 2) return null // كمبيوتر قديم مبيستقبلش من Link
            return XPeer(id, j.optString("name", "جهاز").ifEmpty { "جهاز" }.take(40), host, j.optInt("port", 47810), j.optInt("xv", 0), a)
        }
    }
}

/** شغلانة إرسال (طلب واحد لكل الملفات) — بتشتغل على ثريد */
class XJob(val peer: XPeer, val src: List<XSrc>, val myId: String, val myName: String, val trustTok: String?,
           val now: () -> Long = { System.currentTimeMillis() }) {
    val id = XP.hex(5)
    @Volatile var state = "new"  // offering, waiting, sending, done, rejected, expired, failed, cancelled, partial
    @Volatile var pos = -1
    @Volatile var left = 0L
    @Volatile var cur = -1
    @Volatile var speed = 0.0
    @Volatile var err = ""
    @Volatile var lastNet = ""   // آخر سبب شبكة حقيقي (refused/timeout/stall…) بدل ما يتبتلع
    @Volatile var why = ""
    @Volatile var newTrust: String? = null
    @Volatile var auto = false
    @Volatile var v1 = false
    @Volatile var startAt = 0L
    @Volatile var endAt = 0L
    @Volatile private var cancelled = false
    @Volatile private var conn: HttpURLConnection? = null
    @Volatile private var sock: Socket? = null
    val sent = LongArray(src.size)
    val fileOk = BooleanArray(src.size)
    val fileErr = arrayOfNulls<String>(src.size)
    val total: Long = src.fold(0L) { a, s -> a + s.s }
    var onChange: ((XJob) -> Unit)? = null
    var connect: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection }
    var pollMs = 1000L
    var retryWaits = longArrayOf(1000, 2000, 4000, 8000, 15000, 30000)  // استكمال من آخر بايت وصل عند المستقبل
    private var oid = ""; private var opk = ""; private var okey = ""
    private var lastB = -1L; private var lastT = 0L; private var lastN = 0L
    var startGot = 0L

    fun got(): Long { var t = 0L; for (x in sent) t += x; return t }
    fun doneCount() = fileOk.count { it }
    fun active() = state == "new" || state == "offering" || state == "waiting" || state == "sending"
    fun etaSec(): Long = if (speed <= 1) -1 else ((total - got()) / speed).toLong()

    fun cancel() { cancelled = true; try { conn?.disconnect() } catch (e: Exception) {}; try { sock?.close() } catch (e: Exception) {} }

    private fun ping(force: Boolean = false) {
        val t = now()
        val g = got()
        if (lastB < 0) { lastB = g; lastT = t }
        else if (t - lastT >= 500) { val inst = (g - lastB) * 1000.0 / (t - lastT); speed = if (speed <= 0) inst else speed * 0.6 + inst * 0.4; lastB = g; lastT = t }
        if (force || t - lastN >= 250) { lastN = t; try { onChange?.invoke(this) } catch (e: Exception) {} }
    }

    // كشف التعليق: مفيش تقدم 90 ثانية (كتابة واقفة أو رد مجاش) = اقطع وحاول تاني من مكانك.
    // readTimeout لوحده مش كفاية: الكتابة على سوكيت واقف بتعلّق من غير مهلة.
    @Volatile private var wdAt = 0L
    @Volatile private var wdStop = true
    @Volatile private var wdFired = false
    private fun startWatch(closeIt: () -> Unit) {
        wdStop = false; wdFired = false; wdAt = now()
        Thread({
            while (!wdStop) {
                try { Thread.sleep(5000) } catch (e: Exception) {}
                if (!wdStop && !cancelled && now() - wdAt > 90_000) {
                    wdFired = true
                    try { closeIt() } catch (e: Exception) {}
                    break
                }
            }
        }, "a2r-stall").apply { isDaemon = true }.start()
    }
    private fun wdTouch() { wdAt = now() }
    private fun stopWatch() { wdStop = true }

    private class R(val code: Int, val j: JSONObject)

    /** إرسال البيانات بسوكيت خام: TCP_NODELAY + بافرات كبيرة + قطع 1MB من غير flush/JSON لكل قطعة.
     *  HttpURLConnection مبيسمحش بضبط السوكيت، وبافراته الافتراضية صغيرة. البروتوكول نفسه HTTP/1.1
     *  بـ Content-Length وConnection: close — متوافق مع Link القديم والكمبيوتر. */
    private fun rawPost(path: String, n: Long, body: (OutputStream) -> Unit): R {
        val sk = Socket(); sock = sk
        try {
            try { sk.tcpNoDelay = true } catch (e: Exception) {}
            try { sk.sendBufferSize = 1024 * 1024 } catch (e: Exception) {}
            try { sk.receiveBufferSize = 256 * 1024 } catch (e: Exception) {}
            sk.connect(InetSocketAddress(peer.host, peer.port), 10_000)
            sk.soTimeout = 0   // مفيش مهلة ثابتة وقت النقل — كشف التعليق بالتقدم (90 ثانية) بدلًا منها
            startWatch { try { sk.close() } catch (e: Exception) {} }
            val out = BufferedOutputStream(sk.getOutputStream(), 64 * 1024)
            out.write(("POST $path HTTP/1.1\r\nHost: ${peer.host}:${peer.port}\r\n" +
                "Content-Type: application/octet-stream\r\nContent-Length: $n\r\nConnection: close\r\n\r\n").toByteArray(Charsets.UTF_8))
            body(out)   // قطع 1MB: بتعدّي البافر وتتكتب على السوكيت على طول
            out.flush()
            wdTouch()   // مهلة جديدة لرد المستقبل بعد ما يخلّص حفظ
            val inp = BufferedInputStream(sk.getInputStream(), 64 * 1024)
            val statusLine = readSockLine(inp) ?: throw java.io.IOException("no_reply")
            val code = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: throw java.io.IOException("bad_reply")
            var clen = -1L; var chunked = false
            while (true) {
                val h = readSockLine(inp) ?: break
                if (h.isEmpty()) break
                val k = h.substringBefore(':').trim().lowercase(Locale.ROOT)
                val v = h.substringAfter(':', "").trim()
                if (k == "content-length") clen = v.toLongOrNull() ?: -1L
                if (k == "transfer-encoding" && v.lowercase(Locale.ROOT).contains("chunked")) chunked = true
            }
            val txt = when {
                chunked -> readChunked(inp)
                clen > 0 -> String(readExactly(inp, minOf(clen, 64 * 1024L).toInt()), Charsets.UTF_8)
                clen == 0L -> "{}"
                else -> String(inp.readBytes().take(64 * 1024).toByteArray(), Charsets.UTF_8)   // لحد ما الاتصال يقفل
            }
            return R(code, try { JSONObject(txt.ifEmpty { "{}" }) } catch (e: Exception) { JSONObject() })
        } finally {
            stopWatch()
            try { sk.close() } catch (e: Exception) {}
            sock = null
        }
    }
    private fun readSockLine(inp: InputStream): String? {
        val b = ByteArrayOutputStream()
        while (true) {
            val c = inp.read()
            if (c < 0) return if (b.size() == 0) null else String(b.toByteArray(), Charsets.UTF_8).trimEnd('\r')
            if (c == '\n'.code) return String(b.toByteArray(), Charsets.UTF_8).trimEnd('\r')
            if (b.size() < 8192) b.write(c)
        }
    }
    private fun readExactly(inp: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n); var got = 0
        while (got < n) { val r = inp.read(buf, got, n - got); if (r < 0) break; got += r }
        return if (got == n) buf else buf.copyOf(got)
    }
    private fun readChunked(inp: InputStream): String {
        val all = ByteArrayOutputStream()
        while (true) {
            val sz = readSockLine(inp)?.substringBefore(';')?.trim()?.toIntOrNull(16) ?: break
            if (sz <= 0) { while (true) { val t = readSockLine(inp); if (t.isNullOrEmpty()) break }; break }
            all.write(readExactly(inp, sz))
            readSockLine(inp)   // CRLF بعد كل قطعة
            if (all.size() > 64 * 1024) break
        }
        return String(all.toByteArray(), Charsets.UTF_8)
    }
    /** بيملأ البافر كله قبل الكتابة (مصدر SAF ممكن يرجّع قرايات صغيرة) — كتابة واحدة كبيرة على السوكيت */
    private fun pump(inp: InputStream, out: OutputStream, total: Long, base: Long, idx: Int) {
        val buf = ByteArray(1024 * 1024)
        var left = total; var lastPing = 0L
        while (left > 0) {
            if (cancelled) throw java.io.IOException("cancelled")
            val want = XP.chunkLen(left, buf.size)
            var filled = 0
            while (filled < want) {
                val r = inp.read(buf, filled, want - filled)
                if (r < 0) throw java.io.IOException("file_shrank")
                filled += r
            }
            out.write(buf, 0, filled)
            left -= filled
            sent[idx] = base + (total - left)
            wdTouch()
            val t = now()
            if (left == 0L || t - lastPing >= 250) { lastPing = t; ping() }   // تحديث الشاشة/الإشعار 4 مرات في الثانية بالكتير
        }
    }

    private fun http(method: String, path: String, body: ByteArray?, readTimeout: Int): R? {
        var u: HttpURLConnection? = null
        try {
            u = connect(URL("http://${peer.host}:${peer.port}$path"))
            conn = u
            u.connectTimeout = 6000; u.readTimeout = readTimeout; u.requestMethod = method; u.useCaches = false
            if (body != null) {
                u.doOutput = true
                u.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                u.setFixedLengthStreamingMode(body.size)
                u.outputStream.use { it.write(body) }
            }
            val code = u.responseCode
            val inp = try { if (code in 200..299) u.inputStream else u.errorStream } catch (e: Exception) { null }
            val txt = inp?.use { it.readBytes().toString(Charsets.UTF_8) } ?: "{}"
            return R(code, try { JSONObject(txt) } catch (e: Exception) { JSONObject() })
        } catch (e: Exception) {
            lastNet = XP.netErr(e)
            return null
        } finally { try { u?.disconnect() } catch (e: Exception) {}; conn = null }
    }

    fun run() {
        startAt = now()
        try {
            if (peer.xv >= 2) runV2() else runV1()
        } catch (e: Exception) {
            if (cancelled) state = "cancelled" else { state = "failed"; if (err.isEmpty()) err = lastNet.ifEmpty { XP.netErr(e) } }
        }
        if (cancelled && state != "done") state = "cancelled"
        endAt = now()
        ping(true)
    }

    private fun stop(st: String, e: String = ""): Boolean { state = st; if (e.isNotEmpty()) err = e; return false }

    private fun runV2() {
        if (src.any { it.s < 0 || it.s > XP.MAX_FILE }) { stop("failed", "too_big_local"); return }
        state = "offering"; ping(true)
        val fa = JSONArray()
        for (s in src) fa.put(JSONObject().put("n", s.n).put("r", s.r).put("s", s.s).put("fp", s.fp))
        val body = JSONObject().put("from", myName).put("fid", myId).put("files", fa).put("xv", XP.XV)
        if (!trustTok.isNullOrEmpty()) body.put("tt", trustTok)
        val r = http("POST", "/x2/offer", body.toString().toByteArray(Charsets.UTF_8), 15_000)
        if (cancelled) { state = "cancelled"; return }
        if (r == null) { stop("failed", lastNet.ifEmpty { "no_reply" }); return }
        if (r.code == 404 && r.j.optString("error") == "no_route") { v1 = true; runV1(); return }
        if (r.code == 503) { stop("failed", "queue_full"); return }
        if (r.code != 200) { stop("failed", "offer_" + r.code + ":" + r.j.optString("error")); return }
        oid = r.j.optString("id"); opk = r.j.optString("pk")
        state = "waiting"; ping(true)
        val have = waitAccept() ?: return
        state = "sending"
        for (i in src.indices) sent[i] = XP.resumeOff(have.optLong(i, 0), src[i].s)
        startGot = got()
        ping(true)
        for (i in src.indices) {
            if (cancelled) break
            if (sent[i] >= src[i].s && have.optLong(i, -1) >= src[i].s) { fileOk[i] = true; continue }
            cur = i
            if (!sendFile(i)) break
        }
        cur = -1
        if (cancelled) { sendCancel(); state = "cancelled"; return }
        if (state == "sending") state = if (fileOk.all { it }) "done" else "failed"
    }

    /** بيسأل كل ثانية لحد القبول — بيرجع have لكل ملف */
    private fun waitAccept(): JSONArray? {
        var fails = 0
        while (true) {
            if (cancelled) { sendCancel(); state = "cancelled"; return null }
            val s = status()
            if (s == null) { if (++fails >= 12) { stop("failed", lastNet.ifEmpty { "no_reply" }); return null } }
            else {
                fails = 0
                when (val st = s.optString("state")) {
                    "queued" -> { pos = s.optInt("pos", 0); left = 0 }
                    "asking" -> { pos = 0; left = s.optLong("left", 0) }
                    "accepted", "done" -> {
                        okey = s.optString("key"); auto = s.optBoolean("auto")
                        val t = s.optString("trust"); if (t.isNotEmpty()) newTrust = t
                        return s.optJSONArray("have") ?: JSONArray()
                    }
                    "rejected" -> { stop("rejected", "rejected"); return null }
                    "expired" -> { why = s.optString("why"); stop("expired", if (why == "no_answer") "accept_timeout" else why); return null }
                    "cancelled" -> { why = "receiver"; stop("cancelled"); return null }
                    "gone" -> { stop("failed", "gone"); return null }
                    else -> { stop("failed", st); return null }
                }
                ping(true)
            }
            sleep(pollMs)
        }
    }

    private fun sleep(ms: Long) { var t = 0L; while (t < ms && !cancelled) { try { Thread.sleep(minOf(100L, ms - t)) } catch (e: Exception) {}; t += 100 } }

    private fun status(): JSONObject? {
        val r = http("GET", "/x2/status?id=$oid&pk=$opk", null, 10_000) ?: return null
        if (r.code == 404) return JSONObject().put("state", "gone")
        if (r.code != 200) return null
        return r.j
    }

    private fun sendCancel() { if (oid.isNotEmpty()) http("POST", "/x2/cancel?id=$oid&pk=$opk", ByteArray(0), 5000) }

    /** ملف واحد مع إعادة المحاولة من آخر بايت وصل */
    private fun sendFile(i: Int): Boolean {
        var tries = 0
        while (!cancelled) {
            val before = sent[i]
            val res = postData(i, sent[i])
            when (res) {
                "ok" -> { fileOk[i] = true; ping(true); return true }
                "cancelled" -> { why = "receiver"; state = "cancelled"; return false }
                "fatal" -> { state = "failed"; return false }
            }
            if (cancelled) return false
            if (sent[i] > before) tries = 0
            if (tries >= retryWaits.size) { state = "failed"; if (err.isEmpty()) err = lastNet.ifEmpty { "net" }; return false }
            sleep(retryWaits[tries++])
            // نسأل المستقبل وصله لحد فين
            val s = status() ?: continue
            when (s.optString("state")) {
                "accepted" -> sent[i] = XP.resumeOff(s.optJSONArray("have")?.optLong(i, 0) ?: 0L, src[i].s)
                "done" -> { fileOk[i] = true; return true }
                "cancelled" -> { why = "receiver"; state = "cancelled"; return false }
                "gone", "expired", "failed" -> { state = "failed"; err = "gone"; return false }
            }
        }
        return false
    }

    /** "ok" | "retry" | "cancelled" | "fatal" */
    private fun postData(i: Int, off0: Long): String {
        val s = src[i]
        val off = XP.resumeOff(off0, s.s)
        val n = s.s - off
        var inp: InputStream? = null
        try {
            inp = s.openAt(off)
            val r = rawPost("/x2/data?id=$oid&key=$okey&i=$i&off=$off", n) { out -> pump(inp!!, out, n, off, i) }
            val code = r.code
            val j = r.j
            val srvErr = j.optString("error")
            return when {
                code == 200 -> { sent[i] = s.s; "ok" }
                code == 409 && j.optString("state") == "cancelled" -> "cancelled"
                code == 409 && j.has("have") -> { sent[i] = XP.resumeOff(j.optLong("have"), s.s); "retry" }
                code == 409 -> "retry"
                code == 400 && srvErr == "short" -> "retry"   // وصل ناقص: كمّل من have عند المستقبل
                code == 403 && srvErr == "no_storage_perm" -> { err = "no_storage_perm"; fileErr[i] = err; "fatal" }
                code == 403 || code == 404 -> { err = "gone"; fileErr[i] = err; "fatal" }
                else -> { err = "http_" + code + ":" + srvErr; fileErr[i] = err; "fatal" }  // 500 save_failed (مساحة؟) وغيره: سبب واضح بدل إعادة عمياء
            }
        } catch (e: java.io.FileNotFoundException) {
            err = "no_source"; fileErr[i] = err; return "fatal"
        } catch (e: SecurityException) {
            err = "no_source"; fileErr[i] = err; return "fatal"
        } catch (e: Exception) {
            if (e.message == "file_shrank") { err = "file_changed"; fileErr[i] = err; return "fatal" }
            lastNet = if (wdFired) "stall" else XP.netErr(e)
            return "retry"
        } finally {
            try { inp?.close() } catch (e: Exception) {}
        }
    }

    // ---------- الأجهزة القديمة (1.6.x): طلب لكل ملف، والفولدرات بتتبعت ملفات جنب بعض ----------
    private fun runV1() {
        v1 = true
        state = "sending"; ping(true)
        var anyOk = false; var anyRej = false
        for (i in src.indices) {
            if (cancelled) break
            val s = src[i]
            cur = i
            if (s.s <= 0) { fileErr[i] = "empty"; continue }
            state = "waiting"; ping(true)
            val offer = JSONObject().put("name", s.n).put("size", s.s).put("from", myName)
            val r = http("POST", "/file/offer", offer.toString().toByteArray(Charsets.UTF_8), (XP.V1_HOLD_MS + 15_000).toInt())
            if (cancelled) break
            if (r == null) { fileErr[i] = lastNet.ifEmpty { "no_reply" }; err = fileErr[i]!!; break }
            if (r.code == 409) { fileErr[i] = "busy"; err = "busy"; continue }
            if (r.code != 200) { fileErr[i] = "http_" + r.code + ":" + r.j.optString("error"); err = fileErr[i]!!; continue }
            if (!r.j.optBoolean("accept")) { fileErr[i] = "rejected"; err = "rejected"; anyRej = true; continue }
            state = "sending"; ping(true)
            val id1 = r.j.optString("id"); val key1 = r.j.optString("key")
            try {
                val r1 = s.open().use { src0 -> rawPost("/file?id=$id1&key=$key1&name=${XP.enc(s.n)}", s.s) { out -> pump(src0, out, s.s, 0L, i) } }
                if (r1.code == 200) { fileOk[i] = true; anyOk = true; sent[i] = s.s }
                else {
                    fileErr[i] = "http_" + r1.code + ":" + r1.j.optString("error")
                    err = fileErr[i]!!
                }
            } catch (e: Exception) {
                fileErr[i] = when {
                    cancelled -> "cancelled"
                    e.message == "file_shrank" -> "file_changed"
                    wdFired -> "stall"
                    else -> XP.netErr(e)
                }
                if (!cancelled) err = fileErr[i]!!
            } finally { }
            ping(true)
        }
        cur = -1
        state = when {
            cancelled -> "cancelled"
            fileOk.all { it } -> "done"
            !anyOk && anyRej && fileErr.all { it == null || it == "rejected" } -> "rejected"
            anyOk -> "partial"
            else -> "failed"
        }
    }
}
// ====================== X2-PURE-END ======================

// ====================== نقل الملفات — جزء أندرويد (1.7) ======================
// المستقبل: XRecv (فوق) + AStore (MediaStore في Download/A2R/<فولدر>) — المرسل: XJob. الإشعارات والسجل والثقة هنا.
class AStore(private val c: Context) : XStore {
    private val lock = Any()
    private fun idx(): JSONObject = try { JSONObject(Cfg.p.getString("x2parts", "{}") ?: "{}") } catch (e: Exception) { JSONObject() }
    private fun saveIdx(o: JSONObject) { Cfg.p.edit().putString("x2parts", o.toString()).apply() }
    private fun base(): File = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "A2R")
    private fun relPath(rel: String) = Environment.DIRECTORY_DOWNLOADS + "/A2R/" + (if (rel.isEmpty()) "" else "$rel/")

    override fun canWrite(): Boolean = Build.VERSION.SDK_INT >= 29 || Perm.has(c, Manifest.permission.WRITE_EXTERNAL_STORAGE)

    override fun partSize(pk: String): Long {
        val e = synchronized(lock) { idx().optJSONObject(pk) } ?: return -1
        return try {
            if (Build.VERSION.SDK_INT >= 29) c.contentResolver.openFileDescriptor(Uri.parse(e.optString("u")), "r")?.use { it.statSize } ?: -1
            else { val f = File(e.optString("p")); if (f.exists()) f.length() else -1 }
        } catch (x: Exception) { drop(pk); -1 }
    }

    private fun nameTaken(rel: String, nm: String, ix: JSONObject): Boolean {
        for (k in ix.keys()) { val e = ix.optJSONObject(k) ?: continue; if (e.optString("r") == rel && e.optString("n").equals(nm, true)) return true }
        if (Build.VERSION.SDK_INT >= 29) {
            var q: android.database.Cursor? = null
            try {
                q = c.contentResolver.query(MediaStore.Downloads.EXTERNAL_CONTENT_URI, arrayOf(MediaStore.MediaColumns._ID),
                    MediaStore.MediaColumns.DISPLAY_NAME + "=? AND " + MediaStore.MediaColumns.RELATIVE_PATH + "=?", arrayOf(nm, relPath(rel)), null)
                return (q?.count ?: 0) > 0
            } catch (e: Exception) { return false } finally { try { q?.close() } catch (e: Exception) {} }
        }
        return File(if (rel.isEmpty()) base() else File(base(), rel), nm).exists()
    }

    private fun uniqueName(rel: String, name: String, ix: JSONObject): String {
        if (!nameTaken(rel, name, ix)) return name
        val dot = name.lastIndexOf('.')
        val b = if (dot > 0) name.substring(0, dot) else name
        val ext = if (dot > 0) name.substring(dot) else ""
        for (k in 1..99) { val nm = "$b ($k)$ext"; if (!nameTaken(rel, nm, ix)) return nm }
        return "${System.currentTimeMillis()}_$name"
    }

    private fun entry(pk: String, f: XFile): JSONObject = synchronized(lock) {
        val ix = idx()
        ix.optJSONObject(pk)?.let { return it }
        val name = uniqueName(f.r, f.n, ix)
        val e = JSONObject().put("n", name).put("r", f.r).put("at", System.currentTimeMillis())
        if (Build.VERSION.SDK_INT >= 29) {
            val v = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, name); put(MediaStore.MediaColumns.MIME_TYPE, Xfer.mimeOf(name))
                put(MediaStore.MediaColumns.RELATIVE_PATH, relPath(f.r)); put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
            val u = c.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v) ?: throw java.io.IOException("no_insert")
            e.put("u", u.toString())
        } else {
            val d = if (f.r.isEmpty()) base() else File(base(), f.r)
            d.mkdirs()
            val file = File(d, name)
            if (!file.canonicalPath.startsWith(base().canonicalPath)) throw java.io.IOException("bad_path")
            file.createNewFile()
            e.put("p", file.absolutePath)
        }
        ix.put(pk, e); saveIdx(ix)
        e
    }

    override fun open(pk: String, f: XFile, off: Long): OutputStream {
        val e = entry(pk, f)
        if (Build.VERSION.SDK_INT >= 29) {
            val pfd = c.contentResolver.openFileDescriptor(Uri.parse(e.optString("u")), "rw") ?: throw java.io.IOException("no_fd")
            val fos = FileOutputStream(pfd.fileDescriptor)
            val ch = fos.channel
            try { if (ch.size() > off) ch.truncate(off); ch.position(off) } catch (x: Exception) { try { fos.close(); pfd.close() } catch (y: Exception) {}; throw x }
            return object : OutputStream() {
                override fun write(b: Int) { fos.write(b) }
                override fun write(b: ByteArray, o: Int, l: Int) { fos.write(b, o, l) }
                override fun close() { try { fos.close() } finally { try { pfd.close() } catch (x: Exception) {} } }
            }
        }
        val raf = RandomAccessFile(File(e.optString("p")), "rw")
        try { raf.setLength(off); raf.seek(off) } catch (x: Exception) { raf.close(); throw x }
        return object : OutputStream() {
            override fun write(b: Int) { raf.write(b) }
            override fun write(b: ByteArray, o: Int, l: Int) { raf.write(b, o, l) }
            override fun close() { raf.close() }
        }
    }

    override fun finish(pk: String, f: XFile): Pair<String, String> {
        val e = entry(pk, f)
        var name = e.optString("n")
        val uri: String
        if (Build.VERSION.SDK_INT >= 29) {
            val u = Uri.parse(e.optString("u"))
            try { c.contentResolver.update(u, ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }, null, null) } catch (x: Exception) {}
            try { c.contentResolver.query(u, arrayOf(MediaStore.MediaColumns.DISPLAY_NAME), null, null, null)?.use { q -> if (q.moveToFirst()) name = q.getString(0) ?: name } } catch (x: Exception) {}
            uri = u.toString()
        } else {
            val file = File(e.optString("p"))
            var u: Uri? = null
            try {
                val v = ContentValues().apply {
                    put(MediaStore.MediaColumns.DISPLAY_NAME, name); put(MediaStore.MediaColumns.MIME_TYPE, Xfer.mimeOf(name))
                    @Suppress("DEPRECATION") put(MediaStore.MediaColumns.DATA, file.absolutePath)
                    put(MediaStore.MediaColumns.SIZE, file.length())
                }
                u = c.contentResolver.insert(MediaStore.Files.getContentUri("external"), v)
            } catch (x: Exception) {}
            if (u == null) try { android.media.MediaScannerConnection.scanFile(c, arrayOf(file.absolutePath), null, null) } catch (x: Exception) {}
            uri = u?.toString() ?: Uri.fromFile(file).toString()
        }
        synchronized(lock) { val ix = idx(); ix.remove(pk); saveIdx(ix) }
        return Pair(name, uri)
    }

    override fun drop(pk: String) {
        val e = synchronized(lock) { val ix = idx(); val x = ix.optJSONObject(pk); ix.remove(pk); saveIdx(ix); x } ?: return
        try {
            if (e.has("u")) c.contentResolver.delete(Uri.parse(e.optString("u")), null, null)
            if (e.has("p")) File(e.optString("p")).delete()
        } catch (x: Exception) {}
    }

    /** الأجزاء الناقصة اللي محدش كمّلها بقالها يومين بتتمسح */
    fun purge(maxAge: Long = 2 * DAY_MS) {
        val now = System.currentTimeMillis()
        val old = synchronized(lock) { val ix = idx(); ix.keys().asSequence().toList().filter { now - (ix.optJSONObject(it)?.optLong("at") ?: 0L) > maxAge } }
        for (k in old) drop(k)
    }
}

class USrc(private val c: Context, val uri: Uri, override val n: String, override val r: String, override val s: Long, override val fp: String) : XSrc {
    override fun open(): InputStream = c.contentResolver.openInputStream(uri) ?: throw java.io.FileNotFoundException("no_stream")
    override fun openAt(off: Long): InputStream {
        if (off <= 0) return open()
        // seek حقيقي بدل قراية جيجات عند الاستكمال — لو المزود رفض، نرجع للتخطّي العادي
        try {
            val pfd = c.contentResolver.openFileDescriptor(uri, "r") ?: return super.openAt(off)
            val fis = java.io.FileInputStream(pfd.fileDescriptor)
            fis.channel.position(off)
            return object : java.io.FilterInputStream(fis) {
                override fun close() { try { super.close() } finally { try { pfd.close() } catch (e: Exception) {} } }
            }
        } catch (e: Exception) {
            if (e is java.io.FileNotFoundException || e is SecurityException) throw e
            return super.openAt(off)
        }
    }
}
class FSrc(val f: File, override val n: String, override val r: String, override val fp: String) : XSrc {
    override val s: Long = f.length()
    override fun open(): InputStream = java.io.FileInputStream(f)
    override fun openAt(off: Long): InputStream {
        val fis = java.io.FileInputStream(f)
        if (off > 0) fis.channel.position(off)
        return fis
    }
}

object Xfer {
    const val CH = "xfer"          // طلبات الملفات + وصل (عالية)
    const val CHP = "xferp"        // التقدم (هادية)
    const val MAX_FILE = XP.MAX_FILE
    const val NID_PROG = 0x4711
    const val NID_ASK = 0x4712
    const val LOG_MAX = 300
    @Volatile var lastStatus = ""
    @Volatile private var app: Context? = null
    val jobs = java.util.concurrent.CopyOnWriteArrayList<XJob>()
    private val jobMeta = java.util.concurrent.ConcurrentHashMap<String, JSONObject>()
    @Volatile var nearby: List<XPeer> = emptyList()
    @Volatile var nearbyAt = 0L

    fun init(c: Context) { if (app == null) { Cfg.init(c); app = c.applicationContext } }
    private fun ctx(): Context = app ?: throw IllegalStateException("Xfer.init")

    val store: AStore by lazy { AStore(ctx()) }
    val host = object : XHost {
        override fun now() = System.currentTimeMillis()
        override fun changed() { Ui.changed(); fgSync() }
        override fun ask(o: XIn) { notifyAsk(ctx(), o); Ui.changed() }
        override fun progress(o: XIn) { progressNotif(ctx()); fgSync() }
        override fun finished(o: XIn) { inDone(ctx(), o) }
        override fun trusted(): JSONObject = Xfer.trusted()
        override fun saveTrusted(o: JSONObject) { Cfg.p.edit().putString("trusted", o.toString()).apply(); Ui.changed() }
    }
    val recv: XRecv by lazy { XRecv(store, host) }

    fun sanitize(n0: String): String = XP.cleanName(n0)

    fun mimeOf(name: String): String = when (name.substringAfterLast('.', "").lowercase(Locale.ROOT)) {
        "jpg", "jpeg" -> "image/jpeg"; "png" -> "image/png"; "gif" -> "image/gif"; "webp" -> "image/webp"; "heic" -> "image/heic"
        "mp4" -> "video/mp4"; "mkv" -> "video/x-matroska"; "webm" -> "video/webm"; "3gp" -> "video/3gpp"; "mov" -> "video/quicktime"
        "mp3" -> "audio/mpeg"; "m4a" -> "audio/mp4"; "aac" -> "audio/aac"; "ogg" -> "audio/ogg"; "wav" -> "audio/wav"; "opus" -> "audio/ogg"
        "pdf" -> "application/pdf"; "txt" -> "text/plain"; "apk" -> "application/vnd.android.package-archive"; "zip" -> "application/zip"
        "doc" -> "application/msword"; "docx" -> "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        "xls" -> "application/vnd.ms-excel"; "xlsx" -> "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        "ppt" -> "application/vnd.ms-powerpoint"; "pptx" -> "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        else -> "application/octet-stream"
    }

    /** نوع الملف للأيقونات والفلاتر */
    fun kindOf(name: String): String {
        val m = mimeOf(name)
        return when {
            m.startsWith("image/") -> "img"; m.startsWith("video/") -> "vid"; m.startsWith("audio/") -> "aud"
            m.endsWith("android.package-archive") -> "app"
            else -> "doc"
        }
    }

    // ---------- الثقة («اقبل دايمًا من الجهاز ده») ----------
    fun trusted(): JSONObject = try { JSONObject(Cfg.p.getString("trusted", "{}") ?: "{}") } catch (e: Exception) { JSONObject() }
    fun revoke(fid: String) { val t = trusted(); t.remove(fid); Cfg.p.edit().putString("trusted", t.toString()).apply() }
    private fun trustOut(): JSONObject = try { JSONObject(Cfg.p.getString("trust_out", "{}") ?: "{}") } catch (e: Exception) { JSONObject() }
    fun trustTokFor(peerId: String): String? = trustOut().optString(peerId).ifEmpty { null }
    private fun putTrustOut(peerId: String, tok: String) { val o = trustOut(); o.put(peerId, tok); Cfg.p.edit().putString("trust_out", o.toString()).apply() }

    // ---------- السجل ----------
    fun log(dir: String, name: String, size: Long, other: String, uri: String = "", g: String = "", st: String = "ok", r: String = "", cnt: Int = 1, err: String = "") {
        synchronized(this) {
            val a = history()
            a.put(JSONObject().put("t", System.currentTimeMillis()).put("d", dir).put("n", name).put("s", size).put("o", other.take(40)).put("u", uri)
                .put("g", g).put("st", st).put("r", r).put("c", cnt).put("e", err))
            while (a.length() > LOG_MAX) a.remove(0)
            Cfg.p.edit().putString("xfer_log", a.toString()).apply()
        }
    }
    fun history(c: Context? = null): JSONArray {
        c?.let { Cfg.init(it) }
        return try { JSONArray(Cfg.p.getString("xfer_log", "[]") ?: "[]") } catch (e: Exception) { JSONArray() }
    }
    fun removeLog(pred: (JSONObject) -> Boolean) {
        synchronized(this) {
            val a = history(); val b = JSONArray()
            for (i in 0 until a.length()) { val o = a.optJSONObject(i) ?: continue; if (!pred(o)) b.put(o) }
            Cfg.p.edit().putString("xfer_log", b.toString()).apply()
        }
    }
    fun retryData(g: String): JSONObject? = try { JSONObject(Cfg.p.getString("xfer_retry", "{}") ?: "{}").optJSONObject(g) } catch (e: Exception) { null }
    private fun putRetry(g: String, o: JSONObject) {
        val all = try { JSONObject(Cfg.p.getString("xfer_retry", "{}") ?: "{}") } catch (e: Exception) { JSONObject() }
        all.put(g, o.put("at", System.currentTimeMillis()))
        val keys = all.keys().asSequence().toList().sortedBy { all.optJSONObject(it)?.optLong("at") ?: 0L }
        for (k in keys.take(maxOf(0, keys.size - 20))) all.remove(k)
        Cfg.p.edit().putString("xfer_retry", all.toString()).apply()
    }

    // ---------- الإرسال ----------
    /** meta: {files:[{u|f, n, r, s, fp}]} علشان «جرّب تاني» */
    fun startJob(c: Context, peer: XPeer, srcs: List<XSrc>, meta: JSONObject): XJob {
        init(c)
        val j = XJob(peer, srcs, Cfg.id, Cfg.name, trustTokFor(peer.id))
        jobMeta[j.id] = meta.put("peer", peer.json())
        j.onChange = { progressNotif(ctx()); Ui.changed(); fgSync() }
        jobs.add(j)
        fgSync()   // خدمة الخلفية بتشتغل لوحدها مع النقل — الخروج من التطبيق مبيوقّفوش
        while (jobs.size > 8) { val old = jobs.firstOrNull { !it.active() } ?: break; jobs.remove(old); jobMeta.remove(old.id) }
        Thread({
            locks(true)
            try { j.run() } finally { locks(false) }
            j.newTrust?.let { putTrustOut(peer.id, it) }
            outDone(ctx(), j)
            fgSync()
            kick()
        }, "a2r-send").start()
        kick()
        return j
    }
    fun job(id: String): XJob? = jobs.firstOrNull { it.id == id }

    private fun outDone(c: Context, j: XJob) {
        val g = j.id
        var okN = 0
        for (i in j.src.indices) if (j.fileOk[i]) { okN++; log("out", j.src[i].n, j.src[i].s, j.peer.name, "", g, "ok", j.src[i].r) }
        val left = j.src.size - okN
        if (j.state != "done" && left > 0) {
            val st = if (j.state == "cancelled") "cancel" else if (j.state == "rejected" || j.state == "expired") "rej" else "fail"
            val first = j.src.indices.first { !j.fileOk[it] }
            log("out", j.src[first].n, j.src.indices.filter { !j.fileOk[it] }.fold(0L) { a, i -> a + j.src[i].s }, j.peer.name, "", g, st, j.src[first].r, left,
                j.err.ifEmpty { j.fileErr[first] ?: "" })
            jobMeta[j.id]?.let { m ->
                val fs = m.optJSONArray("files") ?: JSONArray(); val keep = JSONArray()
                for (i in 0 until fs.length()) if (i < j.fileOk.size && !j.fileOk[i]) keep.put(fs.optJSONObject(i))
                putRetry(g, JSONObject().put("peer", m.optJSONObject("peer")).put("files", keep))
            }
        }
        lastStatus = when (j.state) {
            "done" -> "اتبعت ✓ ${j.src.size} ${if (j.src.size == 1) "ملف" else "ملفات"} لـ «${j.peer.name}»"
            "rejected" -> "«${j.peer.name}» رفض"
            "expired" -> "«${j.peer.name}» مردّش"
            "cancelled" -> if (j.why == "receiver") "«${j.peer.name}» لغى النقل" else "اتلغى"
            "partial" -> "اتبعت $okN من ${j.src.size}"
            else -> "النقل اتقطع — " + XP.errAr(j.err.ifEmpty { j.lastNet })
        }
        progressNotif(c)
        Ui.changed()
        fgSync()
    }

    private fun inDone(c: Context, o: XIn) {
        var okN = 0
        for (f in o.files) if (f.done) { okN++; log("in", f.savedName, f.s, o.from, f.uri, o.id, "ok", f.r) }
        if (o.state != "done" && o.startAt > 0 && okN < o.files.size) {
            val st = if (o.state == "cancelled") "cancel" else "fail"
            val rest = o.files.filter { !it.done }
            log("in", rest[0].n, rest.fold(0L) { a, f -> a + f.s }, o.from, "", o.id, st, rest[0].r, rest.size)
        }
        try { nm(c).cancel(NID_ASK) } catch (e: Exception) {}
        if (okN > 0) notifyDone(c, o, okN)
        progressNotif(c)
        Ui.changed()
        fgSync()
    }

    // ---------- الثريد اللي بيمشّي الطابور والإشعارات + قفل الواي فاي وقت النقل ----------
    @Volatile private var ticking = false
    fun kick() {
        if (ticking) return
        synchronized(this) { if (ticking) return; ticking = true }
        Thread({
            var idle = 0
            locks(true)
            try {
                while (idle < 5) {
                    try { Thread.sleep(1000) } catch (e: Exception) {}
                    try { recv.tick() } catch (e: Exception) {}
                    val busy = recv.snapshot().any { !it.ended() } || jobs.any { it.active() }
                    if (busy) { idle = 0; progressNotif(ctx()); Ui.tick(); fgSync() } else idle++
                }
            } finally { locks(false); ticking = false; try { progressNotif(ctx()) } catch (e: Exception) {} }
        }, "a2r-x2tick").apply { isDaemon = true }.start()
    }

    private var wl: PowerManager.WakeLock? = null
    private var wfl: WifiManager.WifiLock? = null
    private var lockN = 0
    @Synchronized private fun locks(on: Boolean) {
        val c = app ?: return
        lockN += if (on) 1 else -1
        try {
            if (lockN > 0 && wl == null) {
                wl = (c.getSystemService(Context.POWER_SERVICE) as PowerManager).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "a2r:xfer").apply { setReferenceCounted(false); acquire(6 * 3600_000L) }
                @Suppress("DEPRECATION")
                wfl = (c.getSystemService(Context.WIFI_SERVICE) as WifiManager).createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "a2r:xfer").apply { setReferenceCounted(false); acquire() }
            } else if (lockN <= 0) {
                lockN = 0
                try { wl?.release() } catch (e: Exception) {}; wl = null
                try { wfl?.release() } catch (e: Exception) {}; wfl = null
            }
        } catch (e: Exception) {}
    }

    // ---------- الإشعارات ----------
    private fun nm(c: Context) = c.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    private fun flags() = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0)
    private fun ic(c: Context) = c.resources.getIdentifier("ic_stat", "drawable", c.packageName)

    fun ensureChannel(c: Context) {
        if (Build.VERSION.SDK_INT < 26) return
        try {
            val m = nm(c)
            if (m.getNotificationChannel(CH) == null) m.createNotificationChannel(NotificationChannel(CH, "نقل الملفات", NotificationManager.IMPORTANCE_HIGH))
            if (m.getNotificationChannel(CHP) == null) m.createNotificationChannel(NotificationChannel(CHP, "تقدّم نقل الملفات", NotificationManager.IMPORTANCE_LOW).apply { setShowBadge(false) })
        } catch (e: Exception) {}
    }

    private fun actPi(c: Context, action: String, id: String, req: Int): PendingIntent {
        val i = Intent(c, MainActivity::class.java).apply { this.action = action; putExtra("offer", id); addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP) }
        return PendingIntent.getActivity(c, req, i, flags())
    }
    private fun svcPi(c: Context, action: String, id: String, req: Int, xfer: Boolean = false): PendingIntent {
        val i = Intent(c, if (xfer) XferService::class.java else LinkService::class.java).apply { this.action = action; putExtra("offer", id) }
        return PendingIntent.getService(c, req, i, flags())
    }
    @Suppress("DEPRECATION")
    private fun nb(c: Context, ch: String, high: Boolean): Notification.Builder =
        if (Build.VERSION.SDK_INT >= 26) Notification.Builder(c, ch) else Notification.Builder(c).setPriority(if (high) Notification.PRIORITY_HIGH else Notification.PRIORITY_LOW)

    fun offerLine(o: XIn): String = "${o.files.size} ${if (o.files.size == 1) "ملف" else "ملفات"} • ${XP.fmtBytes(o.total)}"

    fun notifyAsk(c: Context, o: XIn) {
        ensureChannel(c)
        if (!Perm.notif(c)) return
        val open = actPi(c, "x2_ask", o.id, ("ask" + o.id).hashCode())
        val b = nb(c, CH, true).setSmallIcon(ic(c))
            .setContentTitle("«${o.from}» عايز يبعتلك")
            .setContentText(offerLine(o) + (if (o.files.size == 1) " — " + o.files[0].n else "") + " — قبول أو رفض؟")
            .setContentIntent(open).setAutoCancel(true)
            .setFullScreenIntent(open, true)
            .addAction(Notification.Action.Builder(ic(c), "قبول", svcPi(c, "x2_accept", o.id, ("acc" + o.id).hashCode())).build())
            .addAction(Notification.Action.Builder(ic(c), "رفض", svcPi(c, "x2_reject", o.id, ("rej" + o.id).hashCode())).build())
        if (Build.VERSION.SDK_INT >= 21) b.setCategory(Notification.CATEGORY_CALL)
        if (Build.VERSION.SDK_INT >= 24) b.setUsesChronometer(true).setChronometerCountDown(true).setWhen(o.deadline())
        if (Build.VERSION.SDK_INT >= 26) b.setTimeoutAfter(maxOf(1000L, o.deadline() - System.currentTimeMillis()))
        try { nm(c).notify(NID_ASK, b.build()) } catch (e: Exception) {}
    }

    fun notifyDone(c: Context, o: XIn, n: Int) {
        ensureChannel(c)
        if (!Perm.notif(c)) return
        val f = o.files.firstOrNull { it.done } ?: return
        val pi = if (n == 1) {
            val openI = Intent(Intent.ACTION_VIEW).apply { setDataAndType(Uri.parse(f.uri), mimeOf(f.savedName)); addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK) }
            PendingIntent.getActivity(c, ("open" + f.uri).hashCode(), Intent.createChooser(openI, "افتح «${f.savedName}» بـ…").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), flags())
        } else actPi(c, "x2_history", o.id, ("hist" + o.id).hashCode())
        val n0 = nb(c, CH, true).setSmallIcon(ic(c))
            .setContentTitle("وصلك من ${o.from}")
            .setContentText((if (n == 1) f.savedName else "$n ملفات") + " (" + XP.fmtBytes(o.files.filter { it.done }.fold(0L) { a, x -> a + x.s }) + ") — اتحفظ في Download/A2R")
            .setContentIntent(pi).setAutoCancel(true).build()
        try { nm(c).notify(("done" + o.id).hashCode(), n0) } catch (e: Exception) {}
    }

    /** فيه نقل شغال فعلًا (إرسال أو استقبال مقبول)؟ */
    fun transferActive(): Boolean =
        jobs.any { it.active() } || recv.snapshot().any { it.state == "accepted" }

    @Volatile private var lastFgTry = 0L
    /** خدمة نقل في الخلفية (dataSync) بتشتغل لوحدها أول ما النقل يبدأ وتقف لما يخلص/يفشل/يتلغي —
     *  الخروج من التطبيق أو قفل الشاشة مبيوقّفش النقل، ومش لازم تدوس «خليها في الخلفية».
     *  لو أندرويد رفض بدء الخدمة من الخلفية، بنحاول تاني كل ثانيتين (وخدمة Link الأساسية شغالة أصلًا). */
    fun fgSync() {
        val c = app ?: return
        try {
            if (transferActive()) {
                if (XferService.running) return
                val now = System.currentTimeMillis()
                if (now - lastFgTry < 2000) return
                lastFgTry = now
                XferService.start(c)
            } else if (XferService.running) XferService.stop(c)
        } catch (e: Exception) {}
    }

    private var lastProg = 0L
    /** إشعار واحد للتقدم (إرسال أو استقبال) — بيتحدّث كل ثانية تقريبًا، وهو نفسه إشعار خدمة الخلفية */
    fun progressNotif(c: Context) {
        val now = System.currentTimeMillis()
        if (!transferActive()) { try { nm(c).cancel(NID_PROG) } catch (e: Exception) {}; return }
        if (now - lastProg < 900) return
        lastProg = now
        // إشعار الخدمة لازم يظهر حتى لو إذن الإشعارات مرفوض (أندرويد بيخفيه من الدرج بس الخدمة شغالة)
        if (!XferService.running && !Perm.notif(c)) return
        val n = progressNotification(c) ?: return
        try { nm(c).notify(NID_PROG, n) } catch (e: Exception) {}
    }

    /** بيبني إشعار التقدم الحالي (عنوان + نسبة + سرعة + فاضل + زرار إلغاء) — null لو مفيش نقل */
    fun progressNotification(c: Context): Notification? {
        val j = jobs.lastOrNull { it.active() }
        val o = recv.snapshot().lastOrNull { it.state == "accepted" }
        if (j == null && o == null) return null
        ensureChannel(c)
        val title: String; val got: Long; val total: Long; val sp: Double; val eta: Long; val cnt: String; val cancel: PendingIntent
        if (j != null) {
            title = if (j.state == "waiting") "مستني «${j.peer.name}» يقبل…" else "بيبعت لـ «${j.peer.name}»"
            got = j.got(); total = j.total; sp = j.speed; eta = j.etaSec(); cnt = "${j.doneCount()} من ${j.src.size}"
            cancel = svcPi(c, "x2_cancel_out", j.id, ("co" + j.id).hashCode(), true)
        } else {
            o!!
            title = "بيستقبل من «${o.from}»"
            got = o.got(); total = o.total; sp = o.speed; eta = o.etaSec(); cnt = "${o.doneCount()} من ${o.files.size}"
            cancel = svcPi(c, "x2_cancel_in", o.id, ("ci" + o.id).hashCode(), true)
        }
        val pct = if (total > 0) (got * 100 / total).toInt() else 0
        return nb(c, CHP, false).setSmallIcon(ic(c)).setContentTitle(title)
            .setContentText("$pct% • $cnt • ${XP.fmtSpeed(sp)} • فاضل ${XP.fmtEta(eta)}")
            .setProgress(100, pct, j?.state == "waiting" || j?.state == "offering" || (j == null && o!!.startAt == 0L))
            .setOngoing(true).setOnlyAlertOnce(true)
            .setContentIntent(actPi(c, "x2_view", j?.id ?: o!!.id, 4711))
            .addAction(Notification.Action.Builder(ic(c), "إلغاء", cancel).build())
            .build()
    }

    // ---------- البحث عن الأجهزة ----------
    // الكمبيوتر بيعلن عن نفسه كل 5 ثواني (broadcast على 47811) — بنسجّله هنا أول ما نسمعه
    private val announced = java.util.concurrent.ConcurrentHashMap<String, Pair<XPeer, Long>>()
    fun notePeer(peer: XPeer) { announced[peer.id] = Pair(peer, System.currentTimeMillis()) }
    @Volatile private var lastSweepAt = 0L

    /** بيسأل الشبكة «مين فيه A2R؟» (Link والكمبيوتر) ويجمع الردود. بيشتغل على ثريد.
     *  لو الـ broadcast مجابش كمبيوتر (راوتر/أكسس بيفلتره — وده كان بيخفي الكمبيوتر من الرادار
     *  بينما A2R Home بيلاقيه بفحص الشبكة): بنفحص عناوين الشبكة على /hello زي Home،
     *  مرة كل 20 ثانية بالكتير علشان منزحمش الشبكة. */
    fun scan(ms: Long = 1500): List<XPeer> {
        val out = LinkedHashMap<String, XPeer>()
        var s: DatagramSocket? = null
        try {
            s = DatagramSocket()
            s.broadcast = true
            s.soTimeout = 300
            val q = "A2R-LINK?".toByteArray()
            try { s.send(DatagramPacket(q, q.size, InetAddress.getByName("255.255.255.255"), UDP_PORT)) } catch (e: Exception) {}
            try {
                for (ni in NetworkInterface.getNetworkInterfaces()) {
                    if (!ni.isUp || ni.isLoopback) continue
                    for (ia in ni.interfaceAddresses) { val b = ia.broadcast ?: continue; try { s.send(DatagramPacket(q, q.size, b, UDP_PORT)) } catch (e: Exception) {} }
                }
            } catch (e: Exception) {}
            val end = System.currentTimeMillis() + ms
            val buf = ByteArray(1024)
            while (System.currentTimeMillis() < end) {
                val p = DatagramPacket(buf, buf.size)
                try { s.receive(p) } catch (e: Exception) { continue }
                if (!Pure.isLan(p.address)) continue
                try {
                    val host = p.address.hostAddress ?: continue
                    val peer = XPeer.fromHello(JSONObject(String(p.data, 0, p.length)), host, Cfg.id) ?: continue
                    out[peer.id] = peer
                } catch (e: Exception) {}
            }
        } catch (e: Exception) {
        } finally { try { s?.close() } catch (e: Exception) {} }
        val now = System.currentTimeMillis()
        for ((id, v) in announced) if (now - v.second < 15_000 && !out.containsKey(id)) out[id] = v.first
        if (out.values.none { it.kind == "pc" } && now - lastSweepAt > 20_000) {
            lastSweepAt = now
            for (peer in sweepHello()) out[peer.id] = peer
        }
        return out.values.toList()
    }

    /** فحص TCP لعناوين الشبكة (x.x.x.1..254) على /hello — احتياطي لما الـ broadcast يتفلتر. */
    private fun sweepHello(): List<XPeer> {
        val prefixes = LinkedHashSet<String>(); val mine = HashSet<String>()
        try {
            for (ni in NetworkInterface.getNetworkInterfaces()) {
                if (!ni.isUp || ni.isLoopback) continue
                for (ia in ni.interfaceAddresses) {
                    val a = ia.address
                    if (a is Inet4Address && Pure.isLan(a)) {
                        val ip = a.hostAddress ?: continue
                        mine.add(ip); prefixes.add(ip.substringBeforeLast('.'))
                    }
                }
            }
        } catch (e: Exception) {}
        if (prefixes.isEmpty()) return emptyList()
        val found = java.util.concurrent.ConcurrentLinkedQueue<XPeer>()
        val pool = Executors.newFixedThreadPool(32)
        val latch = CountDownLatch(prefixes.size * 254)
        for (pre in prefixes) for (i in 1..254) {
            val ip = "$pre.$i"
            pool.execute {
                try { if (ip !in mine) hello(ip)?.let { found.add(it) } } catch (e: Exception) {}
                latch.countDown()
            }
        }
        try { latch.await(25, TimeUnit.SECONDS) } catch (e: Exception) {}
        pool.shutdownNow()
        return found.toList()
    }

    /** «اكتب رقمه على الشبكة»: بيجرب Link (47810) وبعدين الكمبيوتر (47800) */
    fun hello(ip0: String): XPeer? {
        val ip = ip0.trim()
        val a = try { InetAddress.getByName(ip) } catch (e: Exception) { return null }
        if (!Pure.isLan(a) || !ip.matches(Regex("[0-9.]{7,15}"))) return null
        for (port in intArrayOf(HTTP_PORT, 47800)) {
            var u: HttpURLConnection? = null
            try {
                u = URL("http://$ip:$port/hello").openConnection() as HttpURLConnection
                u.connectTimeout = 700; u.readTimeout = 900
                if (u.responseCode != 200) continue
                val j = JSONObject(u.inputStream.use { it.readBytes().toString(Charsets.UTF_8) })
                XPeer.fromHello(j, ip, Cfg.id)?.let { return it }
            } catch (e: Exception) {
            } finally { try { u?.disconnect() } catch (e: Exception) {} }
        }
        return null
    }
}

// ====================== PF1: الكمبيوتر يوصل لملفات التلفون (قراية بس) ======================
// بروتوكول موحّد PF1 (الكمبيوتر وHome بيتكلموا بيه بنفس الشكل)، على نفس سيرفر الشبكة الداخلية:
//   POST /pf/ask {id,name}     ← {state:"asking"|"approved"|"rejected"} والتوكن بيتبعت مرة واحدة بس بعد «موافق دايمًا»
//   GET  /pf/files?path=       ← من غير path: الجذور + الأماكن، بـpath: محتويات الفولدر (فولدرات الأول)
//   GET|HEAD /pf/file?path=    ← بث الملف (Range كامل: a-b وa- و-n) — قراية بس، مفيش كتابة ولا مسح ولا تعديل
// /pf/files و/pf/file بهيدر X-A2R-PF-Token. الموافقة مربوطة بـid الكمبيوتر الثابت + سر عشوائي (بيتحفظ بصمته بس)،
// وقايمتها («pf_trust») منفصلة تمامًا عن ثقة استقبال الملفات («trusted») — الموافقة على الاستقبال مش موافقة على قراية الملفات.
// المسار لازم يبقى جوه جذر تخزين حقيقي بعد canonical: مفيش .. يطلع بره، مفيش /data ولا Android/data|obb.
object Pf {
    const val NID_ASK = 0x4713
    private const val MAX_ASKS = 8
    private const val MAX_ITEMS = 20_000
    private const val REASK_GAP_MS = 60_000L   // كمبيوتر اترفض وبطّل يطلب دقيقة وبعدين طلب تاني = طلب جديد يتعرض من الأول

    class Ask(val id: String, var name: String, var ip: String, val created: Long) {
        @Volatile var state = "asking"        // asking, approved, rejected
        @Volatile var lastSeen = created
        @Volatile var tokenOnce: String? = null
        @Volatile var delivered = false
    }
    private val asks = ConcurrentHashMap<String, Ask>()
    private val lock = Any()

    // ---------- الموافقات المحفوظة (منفصلة عن «trusted» بتاعة استقبال الملفات) ----------
    fun trust(): JSONObject = try { JSONObject(Cfg.p.getString("pf_trust", "{}") ?: "{}") } catch (e: Exception) { JSONObject() }
    private fun saveTrust(o: JSONObject) { Cfg.p.edit().putString("pf_trust", o.toString()).apply() }
    fun revoke(id: String) {
        synchronized(lock) { val t = trust(); t.remove(id); saveTrust(t); asks.remove(id) }
        Ui.changed()
    }

    fun asking(): Ask? = asks.values.filter { it.state == "asking" }.minByOrNull { it.created }
    fun askingCount(): Int = asks.values.count { it.state == "asking" }

    /** POST /pf/ask — الكمبيوتر بيكرر الطلب كل ثانيتين لحد ما يترد عليه */
    fun ask(c: Context, j: JSONObject, ip: String): Pair<Int, JSONObject> {
        val id = XP.cleanId(j.optString("id"))
        if (id.isEmpty()) return Pair(400, JSONObject().put("error", "bad_id"))
        val name = XP.cleanFrom(j.optString("name"))
        val now = System.currentTimeMillis()
        var notify: Ask? = null
        val r = synchronized(lock) {
            // تنضيف خفيف: طلبات خلصت من زمان (الموافق ولسه التوكن متسلّمش بيفضل مكانه)
            asks.entries.removeAll { (_, a) -> now - a.lastSeen > 24 * 3600_000L && (a.state == "rejected" || (a.state == "approved" && a.delivered)) }
            val a = asks[id]
            when {
                a != null && a.state == "approved" -> {
                    a.lastSeen = now
                    if (!a.delivered && a.tokenOnce != null) {
                        a.delivered = true; val t = a.tokenOnce; a.tokenOnce = null
                        Pair(200, JSONObject().put("state", "approved").put("token", t))   // مرة واحدة بس
                    } else Pair(200, JSONObject().put("state", "approved"))
                }
                a != null && a.state == "rejected" && now - a.lastSeen <= REASK_GAP_MS -> {
                    a.lastSeen = now
                    Pair(200, JSONObject().put("state", "rejected"))
                }
                a != null && a.state == "asking" -> {
                    val gap = now - a.lastSeen
                    a.lastSeen = now; a.name = name; a.ip = ip
                    if (gap > REASK_GAP_MS) notify = a   // رجع يطلب بعد ما مشي: ننبّه تاني
                    Pair(200, JSONObject().put("state", "asking"))
                }
                trust().has(id) -> Pair(200, JSONObject().put("state", "approved"))   // موافق له من قبل والتوكن اتسلّم — مبيتبعتش تاني في ask
                a == null && askingCount() >= MAX_ASKS -> Pair(503, JSONObject().put("error", "busy"))
                else -> {
                    val na = Ask(id, name, ip, now); asks[id] = na; notify = na
                    Pair(200, JSONObject().put("state", "asking"))
                }
            }
        }
        notify?.let { notifyAsk(c, it); Ui.changed() }
        return r
    }

    /** قرار صاحب التلفون (من الشاشة أو الإشعار) */
    fun decide(c: Context, id: String, yes: Boolean): Boolean {
        val now = System.currentTimeMillis()
        val ok = synchronized(lock) {
            val a = asks[id]
            if (a == null || a.state != "asking") false else {
                if (yes) {
                    val tok = XP.hex(24)
                    val t = trust(); t.put(id, JSONObject().put("n", a.name).put("h", XP.sha256(tok)).put("at", now)); saveTrust(t)
                    a.state = "approved"; a.tokenOnce = tok; a.delivered = false
                } else { a.state = "rejected"; a.tokenOnce = null }
                a.lastSeen = now
                true
            }
        }
        if (ok) {
            try { (c.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).cancel(NID_ASK) } catch (e: Exception) {}
            asking()?.let { notifyAsk(c, it) }   // فيه طلب تاني مستني وراه؟
            Ui.changed()
        }
        return ok
    }

    /** التوكن ده بتاع كمبيوتر موافق له؟ بيرجع الـid أو null */
    private fun tokenPc(tok: String?): String? {
        if (tok.isNullOrEmpty() || tok.length < 16) return null
        val h = XP.sha256(tok); val t = trust()
        for (k in t.keys()) { val e = t.optJSONObject(k) ?: continue; if (XP.safeEq(e.optString("h"), h)) return k }
        return null
    }

    // ---------- جذور التخزين (ذاكرة داخلية + كارت ذاكرة لو موجود) ----------
    class Root(val label: String, val dir: File, val canon: String)

    fun roots(c: Context): List<Root> {
        val out = ArrayList<Root>(); val seen = HashSet<String>()
        fun add(label: String, path: String?) {
            if (path.isNullOrEmpty()) return
            val f = File(path)
            val canon = try { f.canonicalPath } catch (e: Exception) { return }
            if (!f.isDirectory) return
            if (seen.add(canon)) out.add(Root(label, f, canon))
        }
        @Suppress("DEPRECATION")
        val internal = try { Environment.getExternalStorageDirectory()?.path } catch (e: Exception) { null }
        add("الذاكرة الداخلية", internal)
        var sd = 0
        try {
            for (d in c.getExternalFilesDirs(null)) {
                if (d == null) continue
                // <root>/Android/data/<pkg>/files → الجذر هو اللي قبل Android
                val seg = d.path.split('/')
                if (seg.size < 5 || seg[seg.size - 1] != "files" || seg[seg.size - 3] != "data" || seg[seg.size - 4] != "Android") continue
                val rootPath = seg.dropLast(4).joinToString("/").ifEmpty { "/" }
                val before = out.size
                add(when {
                    out.isEmpty() -> "الذاكرة الداخلية"
                    sd == 0 -> "كارت الذاكرة"
                    else -> "كارت الذاكرة ${sd + 1}"
                }, rootPath)
                if (out.size > before && out.last().label != "الذاكرة الداخلية") sd++
            }
        } catch (e: Exception) {}
        // كارت الذاكرة من /proc/mounts كمان: getExternalFilesDirs ممكن ما ترجّعوش
        // على بعض الأجهزة، وقراية /storage بتتمنع من غير صلاحية «كل الملفات»
        try {
            for (line in java.io.File("/proc/mounts").readLines()) {
                val f = line.split(' ')
                if (f.size < 2) continue
                val mp = f[1].replace("\\040", " ")
                if (!mp.matches(Regex("^/storage/[A-Za-z0-9_-]+$"))) continue
                val n = mp.substringAfterLast('/')
                if (n == "emulated" || n == "self") continue
                val before = out.size
                add(if (sd == 0) "كارت الذاكرة" else "كارت الذاكرة ${sd + 1}", mp)
                if (out.size > before) sd++
            }
        } catch (e: Exception) {}
        return out
    }

    /** أماكن سريعة في الذاكرة الداخلية (اللي موجود منها بس) */
    private fun places(rs: List<Root>): JSONArray {
        val a = JSONArray(); val base = rs.firstOrNull()?.dir ?: return a
        val cand = listOf(
            "التنزيلات" to listOf("Download"),
            "الكاميرا" to listOf("DCIM"),
            "الصور" to listOf("Pictures"),
            "الفيديو" to listOf("Movies"),
            "الموسيقى" to listOf("Music"),
            "المستندات" to listOf("Documents"),
            "واتساب" to listOf("Android/media/com.whatsapp/WhatsApp", "WhatsApp"),
        )
        for ((label, rels) in cand) for (rel in rels) {
            val f = File(base, rel)
            if (f.isDirectory) { a.put(JSONObject().put("label", label).put("path", f.path)); break }
        }
        return a
    }

    /** المسار المطلوب → ملف حقيقي جوه جذر تخزين، أو null (برّه الجذور / مسار تطبيق خاص).
     *  الفحص على الـcanonical (الـ.. والروابط الرمزية بتتحل)، والرجوع بمسار الوصول العادي بتاع الجذر */
    private fun resolve(c: Context, path: String): File? {
        if (path.isEmpty() || path.contains('\u0000')) return null
        val canon = try { File(path).canonicalPath } catch (e: Exception) { return null }
        for (r in roots(c)) {
            if (canon == r.canon) return r.dir
            if (canon.startsWith(r.canon + "/")) {
                val rel = canon.substring(r.canon.length + 1)
                val seg = rel.split('/')
                // مسارات التطبيقات الخاصة ممنوعة حتى لو النظام سامح (Android/media مسموح — واتساب هناك)
                if (seg.size >= 2 && seg[0].equals("Android", true) && (seg[1].equals("data", true) || seg[1].equals("obb", true))) return null
                return File(r.dir, rel)
            }
        }
        return null
    }

    /** «لفوق» من الفولدر ده: مسار الأب، أو "" لو ده جذر (يعني ارجع لقايمة الجذور) */
    private fun upOf(c: Context, f: File): String {
        for (r in roots(c)) if (f.path == r.dir.path) return ""
        return f.parentFile?.path ?: ""
    }

    /** GET /pf/files */
    fun files(c: Context, path: String?): Pair<Int, JSONObject> {
        val all = Perm.allFiles(c)
        if (path.isNullOrEmpty()) {
            val rs = roots(c)
            val items = JSONArray()
            for (r in rs) items.put(JSONObject().put("n", r.label).put("d", true).put("root", true).put("path", r.dir.path)
                .put("free", try { r.dir.usableSpace } catch (e: Exception) { 0L })
                .put("total", try { r.dir.totalSpace } catch (e: Exception) { 0L }))
            return Pair(200, JSONObject().put("path", "").put("up", JSONObject.NULL).put("roots", true)
                .put("allFiles", all).put("places", places(rs)).put("items", items))
        }
        val f = resolve(c, path) ?: return Pair(403, JSONObject().put("error", "outside"))
        if (!f.exists()) return Pair(404, JSONObject().put("error", "not_found"))
        if (!f.isDirectory) return Pair(400, JSONObject().put("error", "not_dir"))
        // من غير «كل الملفات» القايمة بترجع اللي النظام سامح بيه بس — ولو اتمنعت خالص بترجع فاضية مع denied، مش بتقع
        val kids = try { f.listFiles() } catch (e: Exception) { null }
        val sorted = (kids?.toList() ?: emptyList()).sortedWith(compareBy({ !it.isDirectory }, { it.name.lowercase(Locale.ROOT) }))
        val items = JSONArray()
        for (k in sorted.take(MAX_ITEMS)) {
            val d = k.isDirectory
            items.put(JSONObject().put("n", k.name).put("d", d)
                .put("s", if (d) 0L else try { k.length() } catch (e: Exception) { 0L })
                .put("m", try { k.lastModified() } catch (e: Exception) { 0L }))
        }
        val r = JSONObject().put("path", f.path).put("up", upOf(c, f)).put("allFiles", all).put("items", items)
        if (kids == null) r.put("denied", true)
        if (sorted.size > MAX_ITEMS) r.put("truncated", true)
        return Pair(200, r)
    }

    /** Range header → (أول بايت، آخر بايت شامل)، null = مفيش/مش مفهوم (الملف كله)، (-1,-1) = برّه الملف (416) */
    fun parseRange(h: String?, size: Long): Pair<Long, Long>? {
        if (h.isNullOrBlank()) return null
        val t = h.trim()
        if (!t.startsWith("bytes=", true)) return null
        val spec = t.substring(6).trim()
        if (spec.contains(',')) return null   // أكتر من مدى في طلب واحد مش مدعوم — يرجع الملف كله
        val dash = spec.indexOf('-')
        if (dash < 0) return null
        val a = spec.substring(0, dash).trim(); val b = spec.substring(dash + 1).trim()
        if (size <= 0) return Pair(-1L, -1L)
        if (a.isEmpty()) {                    // ‎-n : آخر n بايت
            val n = b.toLongOrNull() ?: return null
            if (n <= 0) return Pair(-1L, -1L)
            return Pair(maxOf(0L, size - n), size - 1)
        }
        val start = a.toLongOrNull() ?: return null
        if (start < 0) return null
        if (start >= size) return Pair(-1L, -1L)
        if (b.isEmpty()) return Pair(start, size - 1)
        val end0 = b.toLongOrNull() ?: return null
        if (end0 < start) return Pair(-1L, -1L)
        return Pair(start, minOf(end0, size - 1))
    }

    private fun asciiName(n: String): String = n.map { if (it.code in 32..126 && it != '"' && it != '\\') it else '_' }.joinToString("")

    /** GET|HEAD /pf/file — بث قراية بس */
    private fun file(c: Context, r: XP.Req, out: OutputStream) {
        val f = resolve(c, r.q["path"] ?: "")
        if (f == null) { out.write(XP.resp(403, JSONObject().put("error", "outside"))); out.flush(); return }
        if (!f.exists() || !f.isFile) { out.write(XP.resp(404, JSONObject().put("error", "not_found"))); out.flush(); return }
        val size = try { f.length() } catch (e: Exception) { 0L }
        val range = parseRange(r.headers["range"], size)
        if (range != null && range.first < 0) {
            out.write(("HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */$size\r\nContent-Length: 0\r\n" +
                "Accept-Ranges: bytes\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n").toByteArray())
            out.flush(); return
        }
        val start = range?.first ?: 0L
        val end = range?.second ?: (size - 1)
        val len = if (size == 0L) 0L else end - start + 1
        val sb = StringBuilder()
        sb.append(if (range != null) "HTTP/1.1 206 Partial Content\r\n" else "HTTP/1.1 200 OK\r\n")
        sb.append("Content-Type: ").append(Xfer.mimeOf(f.name)).append("\r\n")
        sb.append("Content-Disposition: attachment; filename=\"").append(asciiName(f.name))
            .append("\"; filename*=UTF-8''").append(XP.enc(f.name).replace("*", "%2A")).append("\r\n")
        sb.append("Accept-Ranges: bytes\r\n")
        if (range != null) sb.append("Content-Range: bytes ").append(start).append('-').append(end).append('/').append(size).append("\r\n")
        sb.append("Content-Length: ").append(len).append("\r\n")
        sb.append("Cache-Control: no-store\r\nConnection: close\r\n\r\n")
        out.write(sb.toString().toByteArray(Charsets.UTF_8))
        if (r.method == "HEAD" || len == 0L) { out.flush(); return }
        var raf: RandomAccessFile? = null
        try {
            raf = RandomAccessFile(f, "r")
            raf.seek(start)
            val buf = ByteArray(256 * 1024)
            var left = len
            while (left > 0) {
                val n = raf.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
                if (n < 0) break   // الملف صغّر وهو بيتبعت — الاتصال هيتقفل على اللي وصل
                out.write(buf, 0, n); left -= n
            }
            out.flush()
        } catch (e: Exception) {
            // الاتصال اتقطع من الكمبيوتر — مفيش حاجة تتعمل
        } finally { try { raf?.close() } catch (e: Exception) {} }
    }

    /** مسارات PF1 (السيرفر بيندهها بعد حارس الشبكة الداخلية). التوكن بتاعها لوحده — مش توكن الاقتران */
    fun handle(c: Context, r: XP.Req, inp: InputStream, out: OutputStream, ip: String) {
        Cfg.init(c)
        fun send(p: Pair<Int, JSONObject>) { out.write(XP.resp(p.first, p.second)); out.flush() }
        when (r.path) {
            "/pf/ask" -> {
                if (r.method != "POST") { send(Pair(405, JSONObject().put("error", "method"))); return }
                if (r.len <= 0 || r.len > 64 * 1024) { send(Pair(413, JSONObject().put("error", "too_big"))); return }
                val j = try { JSONObject(String(XP.readBody(inp, r.len.toInt()), Charsets.UTF_8)) } catch (e: Exception) { null }
                if (j == null) send(Pair(400, JSONObject().put("error", "bad_json"))) else send(ask(c, j, ip))
            }
            "/pf/files", "/pf/file" -> {
                if (tokenPc(r.headers["x-a2r-pf-token"]) == null) { send(Pair(401, JSONObject().put("error", "need_approval"))); return }
                if (r.method != "GET" && r.method != "HEAD") { send(Pair(405, JSONObject().put("error", "method"))); return }
                if (r.path == "/pf/file") file(c, r, out)
                else {
                    val p = files(c, r.q["path"])
                    if (r.method == "HEAD") {
                        val b = p.second.toString().toByteArray(Charsets.UTF_8)
                        out.write(("HTTP/1.1 ${p.first} OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ${b.size}\r\n" +
                            "Cache-Control: no-store\r\nConnection: close\r\n\r\n").toByteArray())
                        out.flush()
                    } else send(p)
                }
            }
            else -> send(Pair(404, JSONObject().put("error", "no_route")))
        }
    }

    // ---------- إشعار طلب الموافقة (زي طلب نقل الملفات) ----------
    private fun notifyAsk(c: Context, a: Ask) {
        Xfer.ensureChannel(c)
        if (!Perm.notif(c)) return
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0)
        val ic = c.resources.getIdentifier("ic_stat", "drawable", c.packageName)
        val open = PendingIntent.getActivity(c, ("pfask" + a.id).hashCode(),
            Intent(c, MainActivity::class.java).apply { action = "pf_ask"; putExtra("offer", a.id); addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP) }, flags)
        fun svc(action: String, req: String) = PendingIntent.getService(c, req.hashCode(),
            Intent(c, LinkService::class.java).apply { this.action = action; putExtra("offer", a.id) }, flags)
        @Suppress("DEPRECATION")
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(c, Xfer.CH) else Notification.Builder(c).setPriority(Notification.PRIORITY_HIGH)
        b.setSmallIcon(ic)
            .setContentTitle("«${a.name}» عايز يوصل لملفات التلفون")
            .setContentText("الكمبيوتر عايز يوصل لملفات التلفون ويقراها — موافق دايمًا ولا رفض؟")
            .setContentIntent(open).setAutoCancel(true).setFullScreenIntent(open, true)
            .addAction(Notification.Action.Builder(ic, "موافق دايمًا", svc("pf_accept", "pfacc" + a.id)).build())
            .addAction(Notification.Action.Builder(ic, "رفض", svc("pf_reject", "pfrej" + a.id)).build())
        if (Build.VERSION.SDK_INT >= 21) b.setCategory(Notification.CATEGORY_CALL)
        try { (c.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).notify(NID_ASK, b.build()) } catch (e: Exception) {}
    }
}

// ====================== 1.7: رسومات شاشات النقل (شريط، دايرة، رادار) ======================
class XBar(c: Context) : View(c) {
    var frac = 0f; set(v) { field = v.coerceIn(0f, 1f); invalidate() }
    var color = 0xFFE6B24A.toInt(); set(v) { field = v; invalidate() }
    private val p = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG)
    private val rf = android.graphics.RectF()
    override fun onDraw(cv: Canvas) {
        val h = height.toFloat(); val w = width.toFloat(); val r = h / 2
        p.color = 0xFF2B303B.toInt(); rf.set(0f, 0f, w, h); cv.drawRoundRect(rf, r, r, p)
        if (frac > 0f) { p.color = color; val fw = maxOf(h, w * frac); if (layoutDirection == View.LAYOUT_DIRECTION_RTL) rf.set(w - fw, 0f, w, h) else rf.set(0f, 0f, fw, h); cv.drawRoundRect(rf, r, r, p) }
    }
}

class XRing(c: Context) : View(c) {
    var frac = 0f; set(v) { field = v.coerceIn(0f, 1f); invalidate() }
    var big = ""; set(v) { field = v; invalidate() }
    var small = ""; set(v) { field = v; invalidate() }
    var color = 0xFFE6B24A.toInt()
    var spin = false
    private var ang = 0f
    private val p = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG)
    private val rf = android.graphics.RectF()
    override fun onDraw(cv: Canvas) {
        val d = minOf(width, height).toFloat(); val sw = d * 0.085f
        val cx = width / 2f; val cy = height / 2f; val r = d / 2 - sw
        rf.set(cx - r, cy - r, cx + r, cy + r)
        p.style = android.graphics.Paint.Style.STROKE; p.strokeWidth = sw; p.strokeCap = android.graphics.Paint.Cap.ROUND
        p.color = 0xFF2B303B.toInt(); cv.drawArc(rf, 0f, 360f, false, p)
        p.color = color
        if (spin) { cv.drawArc(rf, ang, 80f, false, p); ang = (ang + 6) % 360; postInvalidateDelayed(40) }
        else if (frac > 0f) cv.drawArc(rf, -90f, 360f * frac, false, p)
        p.style = android.graphics.Paint.Style.FILL; p.textAlign = android.graphics.Paint.Align.CENTER
        p.color = Color.WHITE; p.textSize = d * 0.2f; p.typeface = Typeface.DEFAULT_BOLD
        cv.drawText(big, cx, cy + d * 0.05f, p)
        p.color = 0xFFBFC5D0.toInt(); p.textSize = d * 0.075f; p.typeface = Typeface.DEFAULT
        cv.drawText(small, cx, cy + d * 0.19f, p)
    }
}

/** الرادار: دواير + لفّة بتدوّر + الأجهزة اللي ردّت حوالين «أنا» */
class XRadar(c: Context) : View(c) {
    var peers: List<XPeer> = emptyList(); set(v) { field = v; invalidate() }
    var onPick: ((XPeer) -> Unit)? = null
    private var ang = 0f
    private val p = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG)
    private val pos = HashMap<String, android.graphics.PointF>()
    private val colors = intArrayOf(0xFFF5D27A.toInt(), 0xFF7FD8C4.toInt(), 0xFFA8B8FF.toInt(), 0xFFD9D9D9.toInt(), 0xFFF2A0A0.toInt(), 0xFFC7A8F0.toInt())
    private val dn = resources.displayMetrics.density
    override fun onDraw(cv: Canvas) {
        val w = width.toFloat(); val h = height.toFloat(); val cx = w / 2; val cy = h / 2
        val R = minOf(w, h) / 2 - 6 * dn
        p.style = android.graphics.Paint.Style.STROKE; p.strokeWidth = 1.2f * dn; p.color = 0x40E6B24A
        for (k in 1..3) cv.drawCircle(cx, cy, R * k / 3, p)
        // اللفّة
        p.style = android.graphics.Paint.Style.FILL
        p.shader = android.graphics.SweepGradient(cx, cy, intArrayOf(0x00E6B24A, 0x00E6B24A, 0x66E6B24A), floatArrayOf(0f, 0.8f, 1f))
        cv.save(); cv.rotate(ang, cx, cy); cv.drawCircle(cx, cy, R, p); cv.restore()
        p.shader = null
        ang = (ang + 3f) % 360
        // أنا
        p.color = 0xFFE6B24A.toInt(); cv.drawCircle(cx, cy, 26 * dn, p)
        p.color = 0xFF1A1405.toInt(); p.textAlign = android.graphics.Paint.Align.CENTER; p.textSize = 14 * dn; p.typeface = Typeface.DEFAULT_BOLD
        cv.drawText("أنا", cx, cy + 5 * dn, p)
        pos.clear()
        val n = peers.size
        for ((k, pr) in peers.withIndex()) {
            val a = Math.toRadians((((pr.id.hashCode() and 0x7fffffff) % 360) * 0.3 + k * 360.0 / maxOf(1, n) - 60))
            val rr = R * (if (k % 2 == 0) 0.72f else 0.9f) - 18 * dn
            val x = cx + (rr * Math.cos(a)).toFloat(); val y = cy + (rr * Math.sin(a)).toFloat()
            pos[pr.id] = android.graphics.PointF(x, y)
            p.color = colors[(pr.id.hashCode() and 0x7fffffff) % colors.size]
            cv.drawCircle(x, y, 24 * dn, p)
            p.style = android.graphics.Paint.Style.STROKE; p.strokeWidth = 2 * dn; p.color = 0xFF0E1015.toInt(); cv.drawCircle(x, y, 24 * dn, p); p.style = android.graphics.Paint.Style.FILL
            p.color = 0xFF1A1405.toInt(); p.textSize = 16 * dn
            cv.drawText(if (pr.kind == "pc") "PC" else pr.name.trim().take(1).uppercase(Locale.ROOT), x, y + 6 * dn, p)
            p.color = Color.WHITE; p.textSize = 12.5f * dn
            cv.drawText(pr.name.take(18), x, y + 40 * dn, p)
            p.color = 0xFFBFC5D0.toInt(); p.textSize = 10.5f * dn; p.typeface = Typeface.DEFAULT
            cv.drawText(if (pr.kind == "pc") "A2R PC" else if (pr.xv >= 2) "A2R Link" else "A2R Link (قديم)", x, y + 54 * dn, p)
            p.typeface = Typeface.DEFAULT_BOLD
        }
        postInvalidateDelayed(50)
    }
    override fun onTouchEvent(e: android.view.MotionEvent): Boolean {
        if (e.action == android.view.MotionEvent.ACTION_UP) {
            var best: XPeer? = null; var bd = (40 * dn) * (40 * dn)
            for (pr in peers) { val q = pos[pr.id] ?: continue; val d = (q.x - e.x) * (q.x - e.x) + (q.y - e.y) * (q.y - e.y); if (d < bd) { bd = d; best = pr } }
            best?.let { onPick?.invoke(it) }
        }
        return true
    }
}

/** اختيار واحد في شاشة «اختار اللي هتبعته» */
class XSel(val key: String, val uri: Uri?, val file: File?, val n: String, val s: Long, val r: String, val kind: String, val fp: String)

// ====================== السيرفر (شبكة البيت بس) ======================
object Server {
    @Volatile private var running = false
    private var ss: ServerSocket? = null
    private var udp: DatagramSocket? = null
    private val pool = Executors.newFixedThreadPool(8) // +1 علشان عرض الملف الواقف ميهمّلش طلبات الاستهلاك
    @Volatile var lastPull = 0L
    @Volatile var lastPuller = ""

    fun start(c: Context) {
        if (running) return
        running = true
        val app = c.applicationContext
        Thread({ httpLoop(app) }, "a2r-http").apply { isDaemon = true }.start()
        Thread({ udpLoop() }, "a2r-udp").apply { isDaemon = true }.start()
    }

    fun stop() { running = false; try { ss?.close() } catch (e: Exception) {}; try { udp?.close() } catch (e: Exception) {} }

    private fun httpLoop(c: Context) {
        while (running) {
            try {
                val s = ServerSocket()
                s.reuseAddress = true
                try { s.receiveBufferSize = 1024 * 1024 } catch (e: Exception) {}   // قبل الـ bind علشان نافذة TCP تكبر من أول اتصال
                s.bind(InetSocketAddress(HTTP_PORT), 8)
                ss = s
                while (running) {
                    val k = s.accept()
                    pool.execute { try { handle(c, k) } catch (e: Exception) {} finally { try { k.close() } catch (e: Exception) {} } }
                }
            } catch (e: Exception) {
                try { Thread.sleep(3000) } catch (x: Exception) {}
            }
        }
    }

    private fun udpLoop() {
        while (running) {
            try {
                val s = DatagramSocket(null as java.net.SocketAddress?)
                s.reuseAddress = true; s.broadcast = true
                // Home على نفس التلفون بيسمع نفس البورت — SO_REUSEPORT لو متاح علشان الاتنين يسمعوا
                try {
                    val opt = Class.forName("jdk.net.ExtendedSocketOptions").getField("SO_REUSEPORT").get(null)
                    s.javaClass.getMethod("setOption", java.net.SocketOption::class.java, Any::class.java)
                        .invoke(s, opt, true)
                } catch (e: Exception) {}
                s.bind(InetSocketAddress(UDP_PORT))
                udp = s
                s.soTimeout = 1000
                val buf = ByteArray(256)
                var lastAnn = 0L
                while (running) {
                    // إعلان دوري زي Home: الكمبيوتر يسجّل Link حتى لو رد البحث اتفلتر
                    // أو Home رد لوحده لأنهم بيشاركوا بورت الاكتشاف على نفس التلفون
                    if (System.currentTimeMillis() - lastAnn >= 5000) {
                        lastAnn = System.currentTimeMillis()
                        try {
                            val m = hello().toString().toByteArray()
                            val targets = HashSet<String>(); targets.add("255.255.255.255")
                            try {
                                for (ni in java.net.NetworkInterface.getNetworkInterfaces()) {
                                    if (!ni.isUp || ni.isLoopback) continue
                                    for (ia in ni.interfaceAddresses) ia.broadcast?.hostAddress?.let { targets.add(it) }
                                }
                            } catch (e: Exception) {}
                            for (t in targets) try {
                                s.send(DatagramPacket(m, m.size, InetAddress.getByName(t), UDP_PORT))
                            } catch (e: Exception) {}
                        } catch (e: Exception) {}
                    }
                    val p = DatagramPacket(buf, buf.size)
                    try { s.receive(p) } catch (e: java.net.SocketTimeoutException) { continue }
                    val msg = String(p.data, 0, p.length).trim()
                    if (!Pure.isLan(p.address)) continue
                    if (msg == "A2R-LINK?") {
                        val r = hello().toString().toByteArray()
                        s.send(DatagramPacket(r, r.size, p.address, p.port))
                    } else if (msg.startsWith("{")) {
                        // إعلان كمبيوتر/جهاز تاني عن نفسه — نسجّله علشان يظهر في الرادار على طول
                        try {
                            val host = p.address.hostAddress
                            if (host != null) XPeer.fromHello(JSONObject(msg), host, Cfg.id)?.let { Xfer.notePeer(it) }
                        } catch (e: Exception) {}
                    }
                }
            } catch (e: Exception) {
                try { Thread.sleep(3000) } catch (x: Exception) {}
            }
        }
    }

    fun hello(): JSONObject = JSONObject().put("a2r", "link").put("name", Cfg.name).put("id", Cfg.id).put("port", HTTP_PORT).put("v", VERSION).put("xv", XP.XV).put("caps", XP.CAPS + ",phonefiles").put("pf", 1).put("speedLimitCap", true)

    private fun handle(c: Context, k: Socket) {
        k.soTimeout = 15000
        try { k.tcpNoDelay = true } catch (e: Exception) {}
        try { k.receiveBufferSize = 1024 * 1024 } catch (e: Exception) {}
        try { k.sendBufferSize = 256 * 1024 } catch (e: Exception) {}
        // بافر قراية 1MB: الافتراضي 8KB كان بيخنق استقبال الملفات (قراية صغيرة ورا صغيرة)
        val i = BufferedInputStream(k.getInputStream(), 1024 * 1024)
        val o = k.getOutputStream()
        if (!Pure.isLan(k.inetAddress)) return send(o, 403, JSONObject().put("error", "not_lan"))
        val r = XP.readHead(i) ?: return
        val method = r.method
        val path = r.path
        val headers = r.headers
        val q = r.q
        val ip = k.inetAddress.hostAddress ?: ""
        val n = r.len
        // 1.7: نقل الملفات (بروتوكول 2 + القديم) — البايتات بتتكتب على التخزين على طول (مش في الذاكرة)
        if (path.startsWith("/x2/") || path == "/file/offer" || (path == "/file" && method == "POST")) {
            Xfer.init(c)
            if (XRoutes.isUpload(r)) k.soTimeout = 60_000
            try { XRoutes.handle(Xfer.recv, r, i, o, ip) } finally { Xfer.kick() }
            return
        }
        // PF1: الكمبيوتر يوصل لملفات التلفون (قراية بس) — بعد حارس الشبكة الداخلية فوق، وبتوكن موافقة لوحده
        if (path.startsWith("/pf/")) {
            if (path == "/pf/file") try { k.sendBufferSize = 1024 * 1024 } catch (e: Exception) {}
            Pf.handle(c, r, i, o, ip)
            return
        }
        if (n > 64 * 1024) return send(o, 413, JSONObject().put("error", "too_big"))
        val body = XP.readBody(i, n.toInt())
        when {
            path == "/hello" -> send(o, 200, hello())
            path == "/pair" && method == "POST" -> pair(o, String(body, Charsets.UTF_8), ip)
            !Cfg.tokenOk(headers["x-a2r-token"]) -> send(o, 401, JSONObject().put("error", "need_pair"))
            path == "/usage" -> {
                val days = q["days"]?.toIntOrNull() ?: 31
                val since = q["since"]?.toLongOrNull() ?: 0L
                lastPull = System.currentTimeMillis(); lastPuller = ip
                if (Speed.on && !Speed.running) Speed.kick(c) // طلب محفوظ مستني: جرّب تاني مع كل سحب
                send(o, 200, Usage.report(c, days, since))
            }
            // تحديد السرعة من A2R Home (بتوكن الاقتران زي باقي القناة): الأرقام ميجابت/ثانية و0 = من غير حد
            path == "/speedlimit" && method == "POST" -> {
                val j = try { JSONObject(String(body, Charsets.UTF_8)) } catch (e: Exception) { null }
                if (j == null) send(o, 400, JSONObject().put("error", "bad_json"))
                else send(o, 200, Speed.fromHome(c, j))
            }
            path == "/rules" && method == "POST" -> {
                val j = try { JSONObject(String(body, Charsets.UTF_8)) } catch (e: Exception) { null }
                if (j == null) send(o, 400, JSONObject().put("error", "bad_json"))
                else {
                    Rules.load()
                    // جسم فيه حقول سرعة بس ميمسحش قواعد الحظر
                    val h = if (j.has("sites") || j.has("apps") || j.has("fbv") || j.has("h")) Rules.apply(j) else Rules.hash
                    if (j.has("speedLimitOn") || j.has("downMbps") || j.has("upMbps")) Speed.fromHome(c, j)
                    send(o, 200, Speed.putFields(JSONObject().put("ok", true).put("h", h).put("access", Perm.access(c))))
                }
            }
            path == "/rules" -> { Rules.load(); send(o, 200, Speed.putFields(Rules.json().put("access", Perm.access(c)))) }
            path == "/apps" -> send(o, 200, InstalledApps.list(c))
            path == "/appicons" -> send(o, 200, JSONObject().put("icons", InstalledApps.icons(c, (q["p"] ?: "").split(',').map { it.trim() }.filter { it.isNotEmpty() })))
            path == "/unpair" && method == "POST" -> { Cfg.removeToken(headers["x-a2r-token"] ?: ""); send(o, 200, JSONObject().put("ok", true)) }
            else -> send(o, 404, JSONObject().put("error", "no_route"))
        }
    }

    private fun pair(o: OutputStream, body: String, addr: String) {
        val now = System.currentTimeMillis()
        if (now < Cfg.lockedUntil) return send(o, 403, JSONObject().put("error", "locked:" + ((Cfg.lockedUntil - now) / 1000 + 1)))
        val j = try { JSONObject(body) } catch (e: Exception) { JSONObject() }
        val code = j.optString("code").trim()
        if (code.isEmpty() || !Pure.safeEq(code, Cfg.code)) {
            Cfg.bad++
            if (Cfg.bad >= 5) { Cfg.bad = 0; Cfg.lockedUntil = now + 60_000; Cfg.newCode(); Ui.changed() }
            return send(o, 403, JSONObject().put("error", "bad_code"))
        }
        Cfg.bad = 0
        val devName = j.optString("device", "A2R Home")
        // 1.5: ربط جهازين A2R ببعض — المرسل بيبعت توكن الرجوع (rtok) + عنوانه، فنسجّله كجهاز نقدر نبعتله.
        // الجهاز التاني بياخد توكن «ملفات بس» — مش توكن A2R Home (اللي بيقرا الاستهلاك والمواقع وبيبعت قواعد الحظر)
        val rtok = j.optString("rtok").trim()
        val rid = j.optString("rid").trim()
        val isPeer = rtok.matches(Regex("[0-9a-f]{48}")) && rid.isNotEmpty() && addr.isNotEmpty() && rid != Cfg.id
        val t = if (isPeer) Cfg.addPToken(devName) else Cfg.addToken(devName)
        if (isPeer) Cfg.putPeer(rid, addr, j.optInt("rport", HTTP_PORT), devName, rtok)
        Cfg.newCode(); Ui.changed()
        send(o, 200, JSONObject().put("token", t).put("name", Cfg.name).put("id", Cfg.id))
    }

    private fun send(o: OutputStream, code: Int, j: JSONObject) {
        val b = j.toString().toByteArray(Charsets.UTF_8)
        val st = when (code) { 200 -> "OK"; 401 -> "Unauthorized"; 403 -> "Forbidden"; 404 -> "Not Found"; else -> "Error" }
        o.write(("HTTP/1.1 $code $st\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ${b.size}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n").toByteArray())
        o.write(b); o.flush()
    }

    fun localIps(): List<String> {
        val out = ArrayList<String>()
        try {
            for (ni in NetworkInterface.getNetworkInterfaces()) {
                if (!ni.isUp || ni.isLoopback) continue
                for (a in ni.inetAddresses) if (a is Inet4Address && a.isSiteLocalAddress) out.add(a.hostAddress ?: "")
            }
        } catch (e: Exception) {}
        return out.filter { it.isNotEmpty() }.distinct()
    }
}

// تحديث الشاشة لو مفتوحة
object Ui {
    @Volatile var hook: (() -> Unit)? = null
    fun changed() { val h = hook ?: return; Handler(Looper.getMainLooper()).post { h() } }
    // 1.7: تحديث خفيف كل ثانية وقت النقل (الأرقام بس — مش بناء الشاشة كلها)
    @Volatile var tickHook: (() -> Unit)? = null
    fun tick() { val h = tickHook ?: return; Handler(Looper.getMainLooper()).post { h() } }
}

// ====================== الخدمة اللي شغالة في الخلفية ======================
// 1.5.1: لو التطبيق وقع، سبب الوقعة بيتكتب في ملف علشان نعرفه (وبعدها أندرويد يكمّل عادي)
object CrashLog {
    @Volatile private var on = false
    fun install(c: Context) {
        if (on) return
        on = true
        val app = c.applicationContext ?: c
        val prev = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            try {
                val sw = java.io.StringWriter(); e.printStackTrace(java.io.PrintWriter(sw))
                val ver = try { app.packageManager.getPackageInfo(app.packageName, 0).versionName } catch (x: Throwable) { "?" }
                val txt = "---- " + android.text.format.DateFormat.format("yyyy-MM-dd HH:mm:ss", System.currentTimeMillis()) +
                    " v" + ver + " Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ") " + Build.MANUFACTURER + " " + Build.MODEL +
                    " thread=" + t.name + "\n" + sw.toString().take(12000) + "\n"
                val files = ArrayList<File>()
                try { app.getExternalFilesDir(null)?.let { files.add(File(it, "crash.txt")) } } catch (x: Throwable) {}
                if (Build.VERSION.SDK_INT < 29) try {
                    val d = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "A2R"); d.mkdirs()
                    files.add(File(d, "link_crash.txt"))
                } catch (x: Throwable) {}
                for (f in files) try {
                    if (f.length() > 200_000) f.delete()
                    f.appendText(txt)
                } catch (x: Throwable) {}
            } catch (x: Throwable) {}
            prev?.uncaughtException(t, e)
        }
    }
}

class LinkService : Service() {
    private val h = Handler(Looper.getMainLooper())
    private var mlock: WifiManager.MulticastLock? = null
    private var netRx: BroadcastReceiver? = null
    private var pkgRx: BroadcastReceiver? = null
    private val tick = object : Runnable {
        override fun run() {
            Thread { try { Usage.snapshot(this@LinkService) } catch (e: Exception) {}; dailyPrune(); try { Xfer.init(this@LinkService); Xfer.store.purge() } catch (e: Exception) {}; try { if (Speed.on && !Speed.running) Speed.kick(this@LinkService) } catch (e: Exception) {} }.start()
            h.postDelayed(this, 15 * 60_000L)
        }
    }

    override fun onBind(i: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        CrashLog.install(this)
        Cfg.init(this)
        goForeground()
        Xfer.init(this)
        Server.start(this)
        Speed.kick(this) // تحديد سرعة محفوظ والإذن موجود: يشتغل لوحده بعد الريستارت/القفل
        try {
            val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            mlock = wm.createMulticastLock("a2r-link").apply { setReferenceCounted(false); acquire() }
        } catch (e: Exception) {}
        // الشبكة اتغيرت (واي فاي ↔ باقة): لقطة علشان الاستهلاك يتحسب على النوع الصح
        netRx = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) { Thread { try { Usage.snapshot(c) } catch (e: Exception) {} }.start() }
        }
        @Suppress("DEPRECATION")
        registerReceiver(netRx, IntentFilter(ConnectivityManager.CONNECTIVITY_ACTION))
        // 1.6.1: تطبيق اتسطّب/اتمسح → قايمة التطبيقات تتعمل من جديد في الطلب الجاي
        pkgRx = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) { InstalledApps.invalidate() }
        }
        try {
            registerReceiver(pkgRx, IntentFilter().apply {
                addAction(Intent.ACTION_PACKAGE_ADDED); addAction(Intent.ACTION_PACKAGE_REMOVED); addAction(Intent.ACTION_PACKAGE_CHANGED); addDataScheme("package")
            })
        } catch (e: Exception) {}
        h.post(tick)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // 1.7: أزرار إشعارات النقل (قبول/رفض/إلغاء) من غير ما التطبيق يتفتح
        val id = intent?.getStringExtra("offer")
        if (id != null) {
            Xfer.init(this)
            when (intent.action) {
                "x2_accept" -> Xfer.recv.decide(id, true)
                "x2_reject" -> Xfer.recv.decide(id, false)
                "x2_cancel_in" -> Xfer.recv.cancel(id, "me")
                "x2_cancel_out" -> Xfer.job(id)?.cancel()
                "pf_accept" -> Pf.decide(this, id, true)
                "pf_reject" -> Pf.decide(this, id, false)
            }
            Xfer.kick(); Ui.changed()
        }
        return START_STICKY
    }

    override fun onDestroy() {
        h.removeCallbacks(tick)
        try { unregisterReceiver(netRx) } catch (e: Exception) {}
        try { pkgRx?.let { unregisterReceiver(it) } } catch (e: Exception) {}
        try { mlock?.release() } catch (e: Exception) {}
        Server.stop()
        Sites.flush()
        super.onDestroy()
    }

    private fun dailyPrune() {
        val dk = Pure.dayKey(System.currentTimeMillis())
        if (Cfg.p.getString("pruned", "") == dk) return
        Cfg.p.edit().putString("pruned", dk).apply()
        try { Sites.prune() } catch (e: Exception) {}
    }

    private fun goForeground() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        ensureChannel(this)
        val pi = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0))
        @Suppress("DEPRECATION")
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, RUN_CH) else Notification.Builder(this).setPriority(Notification.PRIORITY_MIN)
        val n = b.setSmallIcon(resources.getIdentifier("ic_stat", "drawable", packageName))
            .setContentTitle("A2R Link شغال")
            .setContentText("بيبعت استهلاك الجهاز ده لـ A2R Home على واي فاي البيت")
            .setContentIntent(pi).setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, 0x40000000 /* FOREGROUND_SERVICE_TYPE_SPECIAL_USE */)
        else startForeground(1, n)
    }

    companion object {
        // القناة دي للإشعار الثابت بس — لو اتقفلت الخدمة بتفضل شغالة (startForeground بيتنادى عادي)
        const val RUN_CH = "run"
        fun ensureChannel(c: Context) {
            if (Build.VERSION.SDK_INT < 26) return
            val nm = c.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (nm.getNotificationChannel(RUN_CH) == null)
                nm.createNotificationChannel(NotificationChannel(RUN_CH, "A2R Link شغال", NotificationManager.IMPORTANCE_MIN).apply { setShowBadge(false) })
        }
        fun start(c: Context) {
            val i = Intent(c, LinkService::class.java)
            try { if (Build.VERSION.SDK_INT >= 26) c.startForegroundService(i) else c.startService(i) } catch (e: Exception) {}
        }
    }
}

// ====================== خدمة نقل الملفات في الخلفية (dataSync) ======================
// بتشتغل لوحدها أول ما نقل يبدأ (إرسال أو استقبال) وبتقف لما يخلص/يفشل/يتلغي.
// إشعارها هو إشعار التقدم نفسه (نسبة/سرعة/فاضل + إلغاء)، وماسكة WakeLock + WifiLock عالي الأداء
// طول النقل، فالخروج من التطبيق أو قفل الشاشة مبيوقّفش النقل. الاستكمال زي ما هو (أجزاء محفوظة).
class XferService : Service() {
    private val h = Handler(Looper.getMainLooper())
    private var wl: PowerManager.WakeLock? = null
    private var wfl: WifiManager.WifiLock? = null
    private val loop = object : Runnable {
        override fun run() {
            if (!Xfer.transferActive()) { stopNow(); return }
            holdLocks()
            val n = Xfer.progressNotification(this@XferService)
            if (n != null) try {
                (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).notify(Xfer.NID_PROG, n)
            } catch (e: Exception) {}
            h.postDelayed(this, 1000)
        }
    }

    override fun onBind(i: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        running = true
        CrashLog.install(this)
        Cfg.init(this)
        Xfer.init(this)
        holdLocks()
        goForeground()
        h.post(loop)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val id = intent?.getStringExtra("offer")
        if (id != null) {
            Xfer.init(this)
            when (intent.action) {
                "x2_cancel_in" -> Xfer.recv.cancel(id, "me")
                "x2_cancel_out" -> Xfer.job(id)?.cancel()
            }
            Xfer.kick(); Ui.changed()
        }
        if (!Xfer.transferActive()) { stopNow(); return START_NOT_STICKY }
        goForeground()
        return START_NOT_STICKY
    }

    // شيل التطبيق من «الأخيرة» مبيوقّفش النقل — الخدمة بتكمل لحد ما النقل يخلص
    override fun onTaskRemoved(rootIntent: Intent?) { super.onTaskRemoved(rootIntent) }

    // أندرويد 15: خدمة dataSync ليها حد زمني — لما يخلص بنقف نضيف (الاستكمال من الأجزاء المحفوظة)
    override fun onTimeout(startId: Int, fgsType: Int) { stopNow() }

    override fun onDestroy() {
        running = false
        h.removeCallbacks(loop)
        releaseLocks()
        super.onDestroy()
    }

    private fun stopNow() {
        try { if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE) else @Suppress("DEPRECATION") stopForeground(true) } catch (e: Exception) {}
        stopSelf()
    }

    private fun goForeground() {
        val n = Xfer.progressNotification(this) ?: return
        try {
            // 1 = FOREGROUND_SERVICE_TYPE_DATA_SYNC (لازم من أندرويد 14 مع إذن FOREGROUND_SERVICE_DATA_SYNC)
            if (Build.VERSION.SDK_INT >= 29) startForeground(Xfer.NID_PROG, n, 1)
            else startForeground(Xfer.NID_PROG, n)
        } catch (e: Exception) {}
    }

    private fun holdLocks() {
        try {
            if (wl?.isHeld != true)
                wl = (getSystemService(Context.POWER_SERVICE) as PowerManager)
                    .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "a2r:xfer-fg")
                    .apply { setReferenceCounted(false); acquire(6 * 3600_000L) }
        } catch (e: Exception) {}
        try {
            if (wfl?.isHeld != true) {
                @Suppress("DEPRECATION")
                wfl = (applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager)
                    .createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "a2r:xfer-fg")
                    .apply { setReferenceCounted(false); acquire() }
            }
        } catch (e: Exception) {}
    }
    private fun releaseLocks() {
        try { wl?.release() } catch (e: Exception) {}; wl = null
        try { wfl?.release() } catch (e: Exception) {}; wfl = null
    }

    companion object {
        @Volatile var running = false
        fun start(c: Context) {
            val i = Intent(c, XferService::class.java)
            try { if (Build.VERSION.SDK_INT >= 26) c.startForegroundService(i) else c.startService(i) } catch (e: Exception) {}
        }
        fun stop(c: Context) { try { c.stopService(Intent(c, XferService::class.java)) } catch (e: Exception) {} }
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) { CrashLog.install(c); Cfg.init(c); LinkService.start(c); Speed.kick(c) }
}

// ====================== المواقع: قراءة شريط العنوان في المتصفحات بس ======================
class SiteService : AccessibilityService() {
    private var lastRun = 0L
    private val h = Handler(Looper.getMainLooper())
    private var lastAct = 0L          // آخر مرة قفلنا حاجة (علشان ميبقاش فيه لفّ)
    private var lastActKey = ""
    private var lastFb = 0L
    private var lastUnknownRun = 0L
    private var lastBlockHost = ""
    private var lastBlockAt = 0L
    private var launchers: Set<String> = emptySet()
    private var lastBeat = 0L
    private val poll = object : Runnable {
        override fun run() {
            try {
                beat()
                if (Rules.sites.isNotEmpty() || Rules.apps.isNotEmpty()) pollCheck()
            } catch (x: Exception) {}
            h.postDelayed(this, 1200)
        }
    }
    private fun beat() {
        val now = System.currentTimeMillis()
        if (now - lastBeat < 10_000) return
        lastBeat = now
        try { Cfg.p.edit().putLong("acc_seen", now).apply() } catch (x: Exception) {}
    }
    /** أندرويد قديم ومتصفحات قديمة ممكن ما تبعتش أحداث محتوى بعد تحميل الصفحة، فبنفحص النافذة الحالية دوريًا. */
    private fun pollCheck() {
        // كروم القديم: النافذة النشطة ممكن تبقى الكيبورد أو شاشة النظام وشريط العنوان في نافذة كروم وراها.
        var root = try { rootInActiveWindow } catch (x: Exception) { null }
        var pkg = root?.packageName?.toString()
        if (pkg == null || (pkg !in Browsers.IDS && pkg !in Pure.YT_PKGS && pkg !in Rules.apps)) {
            try {
                for (w in windows) {
                    val wr = try { w.root } catch (x: Exception) { null } ?: continue
                    val wp = wr.packageName?.toString()
                    if (wp != null && (wp in Browsers.IDS || wp in Pure.YT_PKGS || wp in Rules.apps)) {
                        if (root != null) @Suppress("DEPRECATION") try { root.recycle() } catch (x: Exception) {}
                        root = wr; pkg = wp; break
                    }
                    @Suppress("DEPRECATION") try { wr.recycle() } catch (x: Exception) {}
                }
            } catch (x: Exception) {}
        }
        if (root == null || pkg == null) { if (root != null) @Suppress("DEPRECATION") try { root.recycle() } catch (x: Exception) {}; return }
        val now = System.currentTimeMillis()
        try {
            if (pkg in Pure.YT_PKGS && Pure.youtubeAppBlocked(Rules.sites)) {
                if (!cool("ytapp:$pkg", now, 800)) { performGlobalAction(GLOBAL_ACTION_HOME); say("يوتيوب مقفول من A2R Home") }
                return
            }
            if (pkg in Rules.apps && Pure.pkgOk(pkg, launchers)) {
                if (!cool("app:$pkg", now, 800)) { performGlobalAction(GLOBAL_ACTION_HOME); say("التطبيق ده مقفول من A2R Home") }
                return
            }
            if (pkg in Browsers.IDS) {
                val t = Browsers.readAddress(root, pkg)
                val r = if (t == null) null else Pure.parseAddress(t)
                if (r != null) {
                    try { Cfg.p.edit().putString("last_seen_host", r.first + "|" + now).apply() } catch (x: Exception) {}
                    if (Pure.hostBlocked(r.first, Rules.sites)) { blockSite(pkg, r.first, now); return }
                }
                // شريط عنوان كروم القديم ممكن يبقى مخفي أو فاضي في الشجرة رغم إن الصفحة مفتوحة:
                // بندوّر في شجرة النافذة على دومين محظور صريح (رابط مكتوب) ونقفله.
                val deep = Browsers.blockedHostInTree(root, Rules.sites)
                if (deep != null) blockSite(pkg, deep, now)
            } else if (Rules.sites.isNotEmpty() && pkg !in Pure.NEVER_APPS && pkg !in launchers && pkg != packageName) {
                val t = Browsers.strictAddress(root) ?: return
                val r = Pure.parseAddress(t) ?: return
                if (Pure.hostBlocked(r.first, Rules.sites)) blockSite(pkg, r.first, now)
            }
        } catch (x: Exception) {
        } finally { @Suppress("DEPRECATION") try { root.recycle() } catch (x: Exception) {} }
    }

    override fun onServiceConnected() {
        CrashLog.install(this)
        super.onServiceConnected()
        Cfg.init(this)
        Cfg.p.edit().putLong("acc_on", System.currentTimeMillis()).apply()
        Rules.load()
        launchers = try {
            packageManager.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME), 0).mapNotNull { it.activityInfo?.packageName }.toSet()
        } catch (x: Exception) { emptySet() }
        Rules.hook = { h.post { watchPackages() } }
        watchPackages()
        beat(); h.removeCallbacks(poll); h.postDelayed(poll, 1200)
        LinkService.start(this)
        Ui.changed()
    }

    /** 1.4: المتصفحات زي الأول + التطبيقات المحظورة + فيسبوك (لو فيديوهات فيسبوك متحظرة). من غير قواعد = المتصفحات بس زي 1.3.
     *  لو فيه مواقع محظورة بنتابع كل التطبيقات، لأن نافذة المتصفح جوه تطبيق (Custom Tab) والـPWA
     *  والمتصفحات اللي مش في القايمة أحداثها مش بتوصل أصلًا لو المتابعة مقصورة على القايمة —
     *  وبره المتصفحات المعروفة بنقرا شريط العنوان الصريح للحظر بس، من غير تسجيل أي موقع. */
    private fun watchPackages() {
        try {
            val i = serviceInfo ?: return
            val all = Rules.sites.isNotEmpty()
            val want: Set<String>? = if (all) null else {
                val w = LinkedHashSet<String>(Browsers.IDS.keys)
                for (p in Rules.apps) if (Pure.pkgOk(p, launchers)) w.add(p)
                if (Rules.fbv) w.addAll(Pure.FB_PKGS)
                if (Prot.guardOn) w.addAll(Pure.GUARD_PKGS) // 1.6: «قفل صفحات الإعدادات»
                w
            }
            val oldFlags = i.flags; val oldTimeout = i.notificationTimeout
            // علشان نوصل لنافذة المتصفح حتى لو النافذة النشطة هي الكيبورد أو نافذة منبثقة
            i.flags = i.flags or AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
                AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS or AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS
            i.eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED or
                AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED or AccessibilityEvent.TYPE_VIEW_FOCUSED
            i.feedbackType = AccessibilityServiceInfo.FEEDBACK_GENERIC
            i.notificationTimeout = 100
            val cur = i.packageNames?.toSet()
            if (cur == want && i.flags == oldFlags && i.notificationTimeout == oldTimeout) return
            i.packageNames = want?.toTypedArray()
            serviceInfo = i
        } catch (x: Exception) {}
    }

    /** جذر نافذة التطبيق ده بالذات، مش شرط النافذة النشطة (الكيبورد/المنبثقة بيخطفوها) */
    private fun rootFor(pkg: String): AccessibilityNodeInfo? {
        val r = try { rootInActiveWindow } catch (x: Exception) { null }
        if (r != null && r.packageName?.toString() == pkg) return r
        if (r != null) @Suppress("DEPRECATION") try { r.recycle() } catch (x: Exception) {}
        try {
            for (w in windows) {
                val wr = try { w.root } catch (x: Exception) { null } ?: continue
                if (wr.packageName?.toString() == pkg) return wr
                @Suppress("DEPRECATION") try { wr.recycle() } catch (x: Exception) {}
            }
        } catch (x: Exception) {}
        return null
    }

    /** موقع محظور ظهر: رجوع، ولو ظهر تاني في 20 ثانية (الرجوع مخرجش منه أو اتفتح تاني) → الشاشة الرئيسية على طول.
     *  ونتأكد بعدها مرتين إنه لسه مش مفتوح. آخر قفل بيتحفظ علشان يبان في الشاشة. */
    private fun blockSite(pkg: String, host: String, now: Long) {
        if (cool("site:$host", now, 800)) return
        val again = host == lastBlockHost && now - lastBlockAt < 20_000
        lastBlockHost = host; lastBlockAt = now
        try { Cfg.p.edit().putString("last_block", "$host|$now").apply() } catch (x: Exception) {}
        performGlobalAction(if (again) GLOBAL_ACTION_HOME else GLOBAL_ACTION_BACK)
        say("الموقع ده مقفول من A2R Home")
        h.postDelayed({ stillOn(pkg, host) }, 900)
        h.postDelayed({ stillOn(pkg, host) }, 2500)
    }

    override fun onInterrupt() {}

    override fun onUnbind(intent: Intent?): Boolean { h.removeCallbacks(poll); Rules.hook = null; Sites.flush(); Ui.changed(); return super.onUnbind(intent) }

    private fun say(t: String) { try { Toast.makeText(this, t, Toast.LENGTH_SHORT).show() } catch (x: Exception) {} }

    /** نفس الحاجة اتقفلت من أقل من ثانية ونص → منعملش تاني (علشان ميحصلش لفّ) */
    private fun cool(key: String, now: Long, ms: Long = 1500): Boolean {
        if (key == lastActKey && now - lastAct < ms) return true
        lastActKey = key; lastAct = now; return false
    }

    override fun onAccessibilityEvent(e: AccessibilityEvent?) {
        val pkg = e?.packageName?.toString() ?: return
        val now = System.currentTimeMillis(); beat()
        // تطبيق يوتيوب نفسه لو موقع يوتيوب محظور (المتصفح القديم بيحوّل الرابط للتطبيق)
        if (pkg in Pure.YT_PKGS && Pure.youtubeAppBlocked(Rules.sites)) {
            if (e.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED || now - lastAct > 2500) {
                if (!cool("ytapp:$pkg", now, 800)) { performGlobalAction(GLOBAL_ACTION_HOME); say("يوتيوب مقفول من A2R Home") }
            }
            return
        }
        // 0) 1.6: صفحة في إعدادات الموبايل بتقفل/تمسح A2R Link → الشاشة الرئيسية (إلا لو الإعدادات اتفتحت بكلمة السر من دقيقتين)
        if (pkg in Pure.GUARD_PKGS) {
            if (Prot.guardOn && !Prot.inGrace) guard(e, pkg, now)
            return
        }
        // 1) تطبيق محظور: أول ما يبان → الشاشة الرئيسية
        if (pkg in Rules.apps && Pure.pkgOk(pkg, launchers)) {
            if (e.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED || now - lastAct > 2500) {
                if (!cool("app:$pkg", now, 800)) { performGlobalAction(GLOBAL_ACTION_HOME); say("التطبيق ده مقفول من A2R Home") }
            }
            return
        }
        // 2) فيديوهات فيسبوك (تجريبي)
        if (pkg in Pure.FB_PKGS) {
            if (!Rules.fbv || now - lastFb < 1000) return
            lastFb = now
            val root = try { rootInActiveWindow } catch (x: Exception) { null } ?: return
            try {
                if (root.packageName?.toString() == pkg && fbOnVideo(root) && !cool("fb", now, 2000)) {
                    performGlobalAction(GLOBAL_ACTION_BACK); say("فيديوهات فيسبوك مقفولة")
                }
            } catch (x: Exception) {
            } finally { @Suppress("DEPRECATION") try { root.recycle() } catch (x: Exception) {} }
            return
        }
        // 3) تطبيق مش متصفح معروف: حظر بس (نافذة متصفح جوه تطبيق / PWA / متصفح مش في القايمة)،
        //    شريط عنوان صريح بس ومن غير تسجيل أي موقع. بيشتغل بس لو فيه مواقع محظورة.
        if (pkg !in Browsers.IDS) {
            if (Rules.sites.isEmpty() || pkg in Pure.NEVER_APPS || pkg in launchers || pkg == packageName) return
            if (now - lastUnknownRun < 900) return
            lastUnknownRun = now
            val root = rootFor(pkg) ?: return
            try {
                val t = Browsers.strictAddress(root) ?: return
                val r = Pure.parseAddress(t) ?: return
                if (Pure.hostBlocked(r.first, Rules.sites)) blockSite(pkg, r.first, now)
            } catch (x: Exception) {
            } finally {
                @Suppress("DEPRECATION") try { root.recycle() } catch (x: Exception) {}
            }
            return
        }
        if (now - lastRun < 500) return
        lastRun = now
        val root = rootFor(pkg) ?: return
        try {
            val text = Browsers.readAddress(root, pkg)
            val r = if (text == null) null else Pure.parseAddress(text)
            if (r != null) {
                Sites.see(r.first, r.second, Browsers.name(pkg), now)
                try { Cfg.p.edit().putString("last_seen_host", r.first + "|" + now).apply() } catch (x: Exception) {}
                if (Pure.hostBlocked(r.first, Rules.sites)) { blockSite(pkg, r.first, now); return }
            }
            val deep = Browsers.blockedHostInTree(root, Rules.sites)
            if (deep != null) blockSite(pkg, deep, now)
        } catch (x: Exception) {
        } finally {
            @Suppress("DEPRECATION") try { root.recycle() } catch (x: Exception) {}
        }
    }

    private var lastGuard = 0L
    /** 1.6: بيقرا الكلام اللي على الشاشة (لحد 600 عنصر) ولو صفحة Link (إيقاف إجباري/مسح/مسح البيانات/تسهيل الاستخدام/مدير الجهاز) → Home */
    private fun guard(e: AccessibilityEvent, pkg: String, now: Long) {
        if (e.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED && now - lastGuard < 600) return
        lastGuard = now
        val texts = ArrayList<String>()
        try { for (t in e.text) if (t != null) texts.add(t.toString()) } catch (x: Exception) {}
        e.contentDescription?.let { texts.add(it.toString()) }
        val root = try { rootInActiveWindow } catch (x: Exception) { null }
        if (root != null) try {
            val q = ArrayDeque<AccessibilityNodeInfo>(); q.add(root)
            var seen = 0
            while (q.isNotEmpty() && seen < 600) {
                val n = q.removeFirst(); seen++
                n.text?.let { texts.add(it.toString()) }
                n.contentDescription?.let { texts.add(it.toString()) }
                for (k in 0 until n.childCount) { val ch = try { n.getChild(k) } catch (x: Exception) { null }; if (ch != null) q.add(ch) }
            }
        } catch (x: Exception) {
        } finally { @Suppress("DEPRECATION") try { root.recycle() } catch (x: Exception) {} }
        if (!Pure.guardHit(texts)) return
        if (cool("guard:$pkg", now, 1200)) return
        performGlobalAction(GLOBAL_ACTION_HOME)
        say("الصفحة دي مقفولة — افتح إعدادات A2R Link بكلمة السر الأول")
    }

    private fun stillOn(pkg: String, host: String) {
        val root = rootFor(pkg) ?: return
        try {
            val t = (if (pkg in Browsers.IDS) Browsers.readAddress(root, pkg) else Browsers.strictAddress(root)) ?: return
            val r = Pure.parseAddress(t) ?: return
            if (Pure.hostBlocked(r.first, Rules.sites)) {
                performGlobalAction(GLOBAL_ACTION_HOME)
                lastActKey = "site:$host"; lastAct = System.currentTimeMillis()
                lastBlockHost = r.first; lastBlockAt = lastAct
            }
        } catch (x: Exception) {
        } finally { @Suppress("DEPRECATION") try { root.recycle() } catch (x: Exception) {} }
    }

    /** تجريبي: تبويب Reels/الفيديو متختار، أو عنوان الصفحة فوق «Reels/فيديو» */
    private fun fbOnVideo(root: AccessibilityNodeInfo): Boolean {
        val scr = Rect(); root.getBoundsInScreen(scr)
        val top = scr.top + (scr.height() * 0.18).toInt()
        val q = ArrayDeque<AccessibilityNodeInfo>(); q.add(root)
        var seen = 0
        while (q.isNotEmpty() && seen < 500) {
            val n = q.removeFirst(); seen++
            val desc = n.contentDescription?.toString() ?: n.text?.toString()
            if (Pure.fbVideoTab(desc, n.isSelected)) return true
            val id = (n.viewIdResourceName ?: "").lowercase(Locale.ROOT)
            if (id.contains("reels_viewer") || id.contains("reel_viewer")) return true
            if (n.text != null && Pure.fbVideoTitle(n.text?.toString())) {
                val b = Rect(); n.getBoundsInScreen(b)
                if (b.bottom in 1..top) return true
            }
            for (k in 0 until n.childCount) { val ch = try { n.getChild(k) } catch (x: Exception) { null }; if (ch != null) q.add(ch) }
        }
        return false
    }
}

// ====================== تحديد السرعة: VPN محلي اختياري (مقفول افتراضيًا) ======================
// أحمد وافق: VPN محلي في Link لو احتاجه، مقفول من الأول، يتفعّل من A2R Home للجهاز ده بس
// (POST /speedlimit بتوكن الاقتران) أو يدويًا من إعدادات Link، ويحدد التنزيل والرفع (ميجابت/ثانية، 0 = من غير حد).
// الترافيك بيعدّي جوه الجهاز نفسه وبيطلع من نفس الشبكة بسوكيتات محمية — مفيش سيرفر برّه ومفيش تشفير.
// Link نفسه (وHome لو على نفس الجهاز) برّه الـVPN: الربط ونقل الملفات والتحديث مبيتحددوش ومبيتكسروش.
// أول تفعيل بس النظام بيسأل إذن VPN. لو الطلب جه من Home والجهاز مقفول/مش في الواجهة: بيتحفظ
// وبيظهر إشعار واضح، وبيتطبق أول ما Link يتفتح (أو على طول لو الإذن موجود أصلًا).

/** Token bucket: بيحدد البايتات/ثانية. 0 = من غير حد. النوم برّه القفل علشان باقي الخيوط متقفش */
class TokenBucket {
    @Volatile private var bps = 0L
    private var tokens = 0.0
    private var lastNs = System.nanoTime()

    fun setMbps(m: Double) {
        synchronized(this) {
            bps = if (m <= 0.0) 0L else (m * 1_000_000.0 / 8.0).toLong().coerceAtLeast(1024L)
            tokens = minOf(tokens, burst())
            lastNs = System.nanoTime()
        }
    }

    private fun burst(): Double = if (bps <= 0) 0.0 else (bps / 4.0).coerceIn(4096.0, 65536.0)

    fun acquire(n: Int) {
        if (bps <= 0 || n <= 0) return
        while (true) {
            val waitMs: Long
            synchronized(this) {
                val now = System.nanoTime()
                tokens = minOf(burst(), tokens + (now - lastNs) / 1e9 * bps)
                lastNs = now
                if (tokens >= n) { tokens -= n; return }
                waitMs = (((n - tokens) / bps) * 1000.0).toLong().coerceIn(1L, 1000L)
            }
            try { Thread.sleep(waitMs) } catch (e: InterruptedException) { return }
        }
    }
}

/** منطق باكتات صافي (من غير أندرويد — عليه اختبار محلي): قراية/بناء IPv4+IPv6 وTCP/UDP checksums */
object VpnPure {
    class Pkt(val v: Int, val proto: Int, val src: ByteArray, val dst: ByteArray,
              val buf: ByteArray, val off: Int, val len: Int)

    fun u16(b: ByteArray, o: Int): Int = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
    fun u32(b: ByteArray, o: Int): Long =
        ((b[o].toLong() and 0xFF) shl 24) or ((b[o + 1].toLong() and 0xFF) shl 16) or
        ((b[o + 2].toLong() and 0xFF) shl 8) or (b[o + 3].toLong() and 0xFF)
    fun p16(b: ByteArray, o: Int, v: Int) { b[o] = (v shr 8).toByte(); b[o + 1] = v.toByte() }
    fun p32(b: ByteArray, o: Int, v: Long) {
        b[o] = (v shr 24).toByte(); b[o + 1] = (v shr 16).toByte(); b[o + 2] = (v shr 8).toByte(); b[o + 3] = v.toByte()
    }

    /** باكت من النفق → أجزاؤها، أو null لو مش TCP/UDP أو متجزأة (fragments بتتساب) */
    fun parse(buf: ByteArray, len: Int): Pkt? {
        if (len < 20) return null
        return when (buf[0].toInt() shr 4 and 0xF) {
            4 -> {
                val ihl = (buf[0].toInt() and 0xF) * 4
                if (ihl < 20 || len < ihl) return null
                val total = u16(buf, 2)
                if (total < ihl || total > len) return null
                val frag = u16(buf, 6)
                if (frag and 0x3FFF != 0) return null // MF أو offset: تجزئة
                val proto = buf[9].toInt() and 0xFF
                if (proto != 6 && proto != 17) return null
                Pkt(4, proto, buf.copyOfRange(12, 16), buf.copyOfRange(16, 20), buf, ihl, total - ihl)
            }
            6 -> {
                if (len < 40) return null
                val plen = u16(buf, 4)
                if (40 + plen > len) return null
                var next = buf[6].toInt() and 0xFF
                var off = 40
                val end = 40 + plen
                while (next == 0 || next == 43 || next == 60) { // hop-by-hop / routing / dest options
                    if (off + 2 > end) return null
                    val nh = buf[off].toInt() and 0xFF
                    val extLen = ((buf[off + 1].toInt() and 0xFF) + 1) * 8
                    off += extLen; next = nh
                    if (off > end) return null
                }
                if (next != 6 && next != 17) return null
                Pkt(6, next, buf.copyOfRange(8, 24), buf.copyOfRange(24, 40), buf, off, end - off)
            }
            else -> null
        }
    }

    private fun sum(b: ByteArray, off: Int, len: Int, init: Long): Long {
        var s = init; var i = off; val end = off + len
        while (i + 1 < end) { s += u16(b, i); i += 2 }
        if (i < end) s += (b[i].toInt() and 0xFF) shl 8
        while (s shr 16 != 0L) s = (s and 0xFFFF) + (s shr 16)
        return s
    }

    /** باكت كاملة راجعة للنفق: seg = TCP/UDP segment والـchecksum بتاعه صفر، وبيتحسب هنا */
    fun build(v: Int, proto: Int, src: ByteArray, dst: ByteArray, seg: ByteArray): ByteArray {
        val headLen = if (v == 4) 20 else 40
        val out = ByteArray(headLen + seg.size)
        if (v == 4) {
            out[0] = 0x45; p16(out, 2, out.size); p16(out, 4, 0); p16(out, 6, 0x4000) // DF
            out[8] = 64; out[9] = proto.toByte()
            System.arraycopy(src, 0, out, 12, 4); System.arraycopy(dst, 0, out, 16, 4)
            p16(out, 10, (sum(out, 0, 20, 0).inv() and 0xFFFF).toInt())
        } else {
            out[0] = 0x60; p16(out, 4, seg.size); out[6] = proto.toByte(); out[7] = 64
            System.arraycopy(src, 0, out, 8, 16); System.arraycopy(dst, 0, out, 24, 16)
        }
        System.arraycopy(seg, 0, out, headLen, seg.size)
        // pseudo-header + segment
        var s = 0L
        s = sum(src, 0, src.size, s); s = sum(dst, 0, dst.size, s)
        s += proto + seg.size
        s = sum(out, headLen, seg.size, s)
        var ck = (s.inv() and 0xFFFF).toInt()
        if (proto == 17 && ck == 0) ck = 0xFFFF
        p16(out, headLen + if (proto == 6) 16 else 6, ck)
        return out
    }

    fun hex(b: ByteArray): String = b.joinToString("") { String.format(Locale.ROOT, "%02x", it) }

    /**
     * مسارات الإنترنت العام بس (IPv4): الشبكة المحلية (راوتر/طابعات/أجهزة البيت) برّه الـVPN
     * فلا بتتحدد ولا بتتكسر، والتحديد على النت بس. بيرجع (عنوان، prefix).
     */
    fun publicRoutesV4(): List<Pair<String, Int>> {
        fun ip(a: Int, b: Int, c: Int, d: Int): Long =
            (a.toLong() shl 24) or (b.toLong() shl 16) or (c.toLong() shl 8) or d.toLong()
        val priv = listOf(
            ip(0,0,0,0) to 8, ip(10,0,0,0) to 8, ip(100,64,0,0) to 10, ip(127,0,0,0) to 8,
            ip(169,254,0,0) to 16, ip(172,16,0,0) to 12, ip(192,0,0,0) to 24, ip(192,0,2,0) to 24,
            ip(192,88,99,0) to 24, ip(192,168,0,0) to 16, ip(198,18,0,0) to 15,
            ip(198,51,100,0) to 24, ip(203,0,113,0) to 24, ip(224,0,0,0) to 4, ip(240,0,0,0) to 4
        )
        var ranges = listOf(0L to 0xFFFFFFFFL)
        for ((base, prefix) in priv) {
            val end = base + (1L shl (32 - prefix)) - 1
            val out = ArrayList<Pair<Long, Long>>()
            for ((a, b) in ranges) {
                if (end < a || base > b) { out.add(a to b); continue }
                if (a < base) out.add(a to base - 1)
                if (end < b) out.add(end + 1 to b)
            }
            ranges = out
        }
        val routes = ArrayList<Pair<String, Int>>()
        for ((a0, b) in ranges) {
            var a = a0
            while (a <= b) {
                var size = 1L
                while (a % (size * 2) == 0L && a + size * 2 - 1 <= b) size *= 2
                var bits = 0; var t = size
                while (t > 1) { t = t shr 1; bits++ }
                routes.add(((a shr 24) and 255).toString() + "." + ((a shr 16) and 255) + "." +
                    ((a shr 8) and 255) + "." + (a and 255) to 32 - bits)
                a += size
            }
        }
        return routes
    }
}

object Speed {
    const val CH = "speed"
    const val NID_ASK = 4711
    const val NID_RUN = 4712
    @Volatile var running = false          // الـVPN شغال فعليًا دلوقتي (speedVpnOn)
    @Volatile private var tunTotal = -1L   // إجمالي بايتات النفق من أول مرة (لخصمها من عدّاد الجهاز)
    @Volatile private var tunSavedAt = 0L

    val on: Boolean get() = Cfg.p.getBoolean("sl_on", false)
    val down: Double get() = Cfg.p.getFloat("sl_down", 0f).toDouble()
    val up: Double get() = Cfg.p.getFloat("sl_up", 0f).toDouble()
    val pending: Boolean get() = Cfg.p.getBoolean("sl_pending", false)
    val src: String get() = Cfg.p.getString("sl_src", "") ?: ""
    val at: Long get() = Cfg.p.getLong("sl_at", 0L)

    fun fmt(m: Double): String = when {
        m <= 0.0 -> "من غير حد"
        m == m.toLong().toDouble() -> "${m.toLong()} ميجا"
        else -> String.format(Locale.ROOT, "%.2f", m).trimEnd('0').trimEnd('.') + " ميجا"
    }

    fun ratesTxt(): String = "تنزيل " + fmt(down) + " • رفع " + fmt(up)

    /** الحقول الأربعة اللي Home بيقراها (في رد /speedlimit وفي /usage) */
    fun putFields(o: JSONObject): JSONObject = o
        .put("speedLimitOn", on)
        .put("downMbps", Math.round(down * 1000.0) / 1000.0)
        .put("upMbps", Math.round(up * 1000.0) / 1000.0)
        .put("speedVpnOn", running)

    fun prepare(c: Context): Intent? = try { VpnService.prepare(c) } catch (e: Exception) { null }

    private fun clamp(m: Double): Double = if (m.isNaN() || m.isInfinite() || m < 0.0) 0.0 else minOf(m, 1000.0)

    /**
     * تطبيق طلب (من Home أو يدوي). null = سيب القيمة زي ما هي.
     * بيتحفظ بـcommit قبل الرد، ولو الإذن ناقص بيبقى pending + إشعار — مبيفشلش بصمت.
     */
    fun apply(c: Context, wantOn: Boolean?, wantDown: Double?, wantUp: Double?, from: String): JSONObject {
        Cfg.init(c)
        val nOn = wantOn ?: on
        val nDown = clamp(wantDown ?: down)
        val nUp = clamp(wantUp ?: up)
        val changed = nOn != on || nDown != down || nUp != up
        val e = Cfg.p.edit()
        e.putBoolean("sl_on", nOn).putFloat("sl_down", nDown.toFloat()).putFloat("sl_up", nUp.toFloat())
            .putString("sl_src", from)
        if (changed) e.putLong("sl_at", System.currentTimeMillis())
        if (!nOn) e.putBoolean("sl_pending", false)
        e.commit()
        kick(c, notifyIfPending = changed)
        Ui.changed()
        return putFields(JSONObject().put("ok", true))
    }

    /** جسم POST /speedlimit من Home: {"speedLimitOn":..,"downMbps":..,"upMbps":..,"t":..} */
    fun fromHome(c: Context, j: JSONObject): JSONObject {
        val wantOn = if (j.has("speedLimitOn")) j.optBoolean("speedLimitOn", false) else null
        val wantDown = if (j.has("downMbps")) j.optDouble("downMbps", Double.NaN) else null
        val wantUp = if (j.has("upMbps")) j.optDouble("upMbps", Double.NaN) else null
        return apply(c, wantOn, wantDown, wantUp, "home")
    }

    /**
     * تشغيل/إيقاف فعلي حسب الحالة المحفوظة. الإذن ناقص أو النظام رفض التشغيل من الخلفية
     * = pending محفوظ + إشعار واضح، وبيتجرّب تاني أول ما Link يتفتح / مع كل سحب من Home.
     */
    fun kick(c: Context, notifyIfPending: Boolean = false) {
        Cfg.init(c)
        if (!on) {
            if (running) try { c.stopService(Intent(c, LinkVpnService::class.java)) } catch (e: Exception) {}
            return
        }
        if (prepare(c) != null) {
            Cfg.p.edit().putBoolean("sl_pending", true).apply()
            if (notifyIfPending) notifyAsk(c)
            return
        }
        Cfg.p.edit().putBoolean("sl_pending", false).apply()
        val inst = LinkVpnService.instance
        if (running && inst != null) { inst.updateRates(); return }
        val i = Intent(c, LinkVpnService::class.java).setAction("apply")
        try {
            if (Build.VERSION.SDK_INT >= 26) c.startForegroundService(i) else c.startService(i)
        } catch (e: Exception) {
            // أندرويد رفض التشغيل من الخلفية: الطلب محفوظ وهيتطبق أول ما Link يتفتح
            Cfg.p.edit().putBoolean("sl_pending", true).apply()
            if (notifyIfPending) notifyAsk(c, background = true)
        }
    }

    /** النظام قفل الـVPN (اتقفل من الإعدادات أو تطبيق VPN تاني اشتغل) — منقاومش، بس نبلّغ */
    fun revoked(c: Context) {
        Cfg.init(c)
        if (!on) return
        Cfg.p.edit().putBoolean("sl_pending", true).apply()
        notifyAsk(c, revoked = true)
        Ui.changed()
    }

    private fun ensureChannel(c: Context) {
        if (Build.VERSION.SDK_INT < 26) return
        val nm = c.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (nm.getNotificationChannel(CH) == null)
            nm.createNotificationChannel(NotificationChannel(CH, "تحديد السرعة", NotificationManager.IMPORTANCE_HIGH).apply { setShowBadge(false) })
    }

    fun notifyAsk(c: Context, background: Boolean = false, revoked: Boolean = false) {
        try {
            ensureChannel(c)
            val pi = PendingIntent.getActivity(c, 7,
                Intent(c, MainActivity::class.java).setAction("speed_ask").putExtra("speed_ask", 1)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
                PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0))
            @Suppress("DEPRECATION")
            val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(c, CH) else Notification.Builder(c).setPriority(Notification.PRIORITY_HIGH)
            val why = when {
                revoked -> "تحديد السرعة اتقفل من النظام (أو تطبيق VPN تاني اشتغل). دوس هنا علشان تشغّله تاني."
                background -> "اتطلب تحديد سرعة الجهاز ده (" + ratesTxt() + ") وهيتطبق أول ما تفتح A2R Link. دوس هنا."
                else -> "اتطلب تحديد سرعة الجهاز ده (" + ratesTxt() + "). دوس هنا ووافق على إذن الـVPN المحلي علشان يشتغل."
            }
            val n = b.setSmallIcon(c.resources.getIdentifier("ic_stat", "drawable", c.packageName))
                .setContentTitle("تحديد السرعة مستني موافقتك")
                .setContentText(why).setStyle(Notification.BigTextStyle().bigText(why))
                .setContentIntent(pi).setAutoCancel(false).setOngoing(true).build()
            (c.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).notify(NID_ASK, n)
        } catch (e: Exception) {}
    }

    fun clearAsk(c: Context) {
        try { (c.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).cancel(NID_ASK) } catch (e: Exception) {}
    }

    // ---- بايتات النفق: عدّاد الجهاز بيحسب النفق + الشبكة الحقيقية، فبنخصم النفق من الإجمالي ----
    fun tunBytes(c: Context): Long {
        Cfg.init(c)
        if (tunTotal < 0) tunTotal = Cfg.p.getLong("sl_tun_total", 0L)
        return tunTotal
    }

    fun addTun(c: Context, n: Int) {
        if (n <= 0) return
        tunBytes(c)
        tunTotal += n
        val now = System.currentTimeMillis()
        if (now - tunSavedAt > 5000) { tunSavedAt = now; Cfg.p.edit().putLong("sl_tun_total", tunTotal).apply() }
    }

    fun saveTun(c: Context) {
        Cfg.init(c)
        if (tunTotal >= 0) Cfg.p.edit().putLong("sl_tun_total", tunTotal).commit()
    }
}

/** خدمة الـVPN المحلي: تمرير TCP/UDP حقيقي من النفق بسوكيتات محمية + تحديد سرعة الاتجاهين */
class LinkVpnService : VpnService() {
    companion object { @Volatile var instance: LinkVpnService? = null }
    fun updateRates() { downBucket.setMbps(Speed.down); upBucket.setMbps(Speed.up); goForeground() }
    private val downBucket = TokenBucket()
    private val upBucket = TokenBucket()
    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var engineOn = false
    private val tunWriteLock = Any()
    private var tunOut: FileOutputStream? = null
    private val tcpFlows = ConcurrentHashMap<String, TcpFlow>()
    private val udpFlows = ConcurrentHashMap<String, UdpFlow>()
    private val pool = Executors.newCachedThreadPool { r -> Thread(r, "a2r-vpn").apply { isDaemon = true } }
    private val rnd = SecureRandom()

    private class TcpFlow(
        val key: String, val v: Int, val cIp: ByteArray, val cPort: Int,
        val sIp: ByteArray, val sPort: Int
    ) {
        val sock = Socket()
        @Volatile var closed = false
        @Volatile var established = false
        var clientIsn = 0L
        var expectSeq = 0L            // اللي جاي من العميل بعده (بيتقدم مع الحجز في الطابور)
        var writtenSeq = 0L           // اللي اتكتب فعلًا للسيرفر (ده اللي بنعمل عليه ACK)
        var serverSeq = 0L            // اللي هنبعته للعميل بعده
        @Volatile var clientAcked = 0L
        @Volatile var clientWindow = 65535L
        var clientWscale = 0
        var clientMss = 1460
        @Volatile var finFromClient = false
        @Volatile var finToClient = false
        @Volatile var lastActive = System.currentTimeMillis()
        val queue = LinkedBlockingQueue<ByteArray?>()
        val queuedBytes = java.util.concurrent.atomic.AtomicInteger(0)
        val lock = Object()
    }

    private class UdpFlow(val key: String, val v: Int, val cIp: ByteArray, val cPort: Int,
                          val sIp: ByteArray, val sPort: Int) {
        val sock = DatagramSocket()
        @Volatile var closed = false
        @Volatile var lastActive = System.currentTimeMillis()
        val sendQ = Executors.newSingleThreadExecutor { r -> Thread(r, "a2r-vpn-udp").apply { isDaemon = true } }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        CrashLog.install(this); Cfg.init(this)
        if (intent?.action == "stop") { // زرار «اقفل» في إشعار التشغيل: قفل يدوي كامل
            Speed.apply(this, false, null, null, "manual")
            stopEngine(); stopSelf(); return START_NOT_STICKY
        }
        if (!Speed.on) { stopEngine(); stopSelf(); return START_NOT_STICKY }
        downBucket.setMbps(Speed.down); upBucket.setMbps(Speed.up)
        if (engineOn) { goForeground(); return START_STICKY } // السرعات اتحدثت على طول من غير قطع
        if (!startEngine()) { stopSelf(); return START_NOT_STICKY }
        return START_STICKY
    }

    override fun onRevoke() { stopEngine(); Speed.revoked(this); super.onRevoke() }
    override fun onDestroy() { stopEngine(); super.onDestroy() }

    private fun goForeground() {
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                if (nm.getNotificationChannel(Speed.CH) == null)
                    nm.createNotificationChannel(NotificationChannel(Speed.CH, "تحديد السرعة", NotificationManager.IMPORTANCE_LOW).apply { setShowBadge(false) })
            }
            val pi = PendingIntent.getActivity(this, 8, Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0))
            val stopPi = PendingIntent.getService(this, 9, Intent(this, LinkVpnService::class.java).setAction("stop"),
                PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0))
            @Suppress("DEPRECATION")
            val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, Speed.CH) else Notification.Builder(this).setPriority(Notification.PRIORITY_LOW)
            val n = b.setSmallIcon(resources.getIdentifier("ic_stat", "drawable", packageName))
                .setContentTitle("تحديد السرعة شغال")
                .setContentText(Speed.ratesTxt() + " — VPN محلي على الجهاز ده بس")
                .setContentIntent(pi).setOngoing(true)
                .addAction(android.R.drawable.ic_menu_close_clear_cancel, "اقفل تحديد السرعة", stopPi)
                .build()
            if (Build.VERSION.SDK_INT >= 34) startForeground(Speed.NID_RUN, n, 0x40000000 /* SPECIAL_USE */)
            else startForeground(Speed.NID_RUN, n)
        } catch (e: Exception) {}
    }

    private fun startEngine(): Boolean {
        val b = Builder()
        b.setSession("A2R Link — تحديد السرعة")
        b.setMtu(1500)
        try { b.setBlocking(true) } catch (e: Exception) {}
        b.addAddress("10.7.0.2", 32)
        // الإنترنت العام بس: الشبكة المحلية برّه التحديد (راوتر/أجهزة البيت/نقل ملفات محلي)
        for ((addr, prefix) in VpnPure.publicRoutesV4()) try { b.addRoute(addr, prefix) } catch (e: Exception) {}
        try { b.addAddress("fd00:7::2", 128); b.addRoute("2000::", 3) } catch (e: Exception) {} // IPv6 العام بس
        // DNS الشبكة الحالية زي ما هو (بيعدّي من النفق وبيتforward لعنوانه) — ولو معرفناش، بديل عام
        var dns = 0
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            @Suppress("DEPRECATION") val lp = if (Build.VERSION.SDK_INT >= 23) cm.getLinkProperties(cm.activeNetwork) else null
            for (d in lp?.dnsServers ?: emptyList()) {
                val h = d.hostAddress ?: continue
                try { b.addDnsServer(h); dns++ } catch (e: Exception) {}
            }
        } catch (e: Exception) {}
        if (dns == 0) try { b.addDnsServer("1.1.1.1") } catch (e: Exception) {}
        // Link نفسه برّه: الربط مع Home ونقل الملفات والتحديث مبيتحددوش. وHome لو على نفس الجهاز.
        try { b.addDisallowedApplication(packageName) } catch (e: Exception) {}
        try { b.addDisallowedApplication("com.a2r.home") } catch (e: Exception) {}
        try {
            b.setConfigureIntent(PendingIntent.getActivity(this, 10, Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0)))
        } catch (e: Exception) {}
        val fd = try { b.establish() } catch (e: Exception) { null }
        if (fd == null) {
            Cfg.p.edit().putBoolean("sl_pending", true).apply()
            Speed.notifyAsk(this, revoked = true)
            return false
        }
        instance = this
        tun = fd
        tunOut = FileOutputStream(fd.fileDescriptor)
        engineOn = true
        Speed.running = true
        Cfg.p.edit().putBoolean("sl_pending", false).apply()
        Speed.clearAsk(this)
        goForeground()
        pool.execute { tunLoop(fd) }
        pool.execute { cleanupLoop() }
        Ui.changed()
        return true
    }

    private fun stopEngine() {
        if (instance === this) instance = null
        if (!engineOn && tun == null) { Speed.running = false; return }
        engineOn = false
        Speed.running = false
        try { tun?.close() } catch (e: Exception) {}
        tun = null; tunOut = null
        for (f in tcpFlows.values) closeTcp(f)
        for (f in udpFlows.values) closeUdp(f)
        tcpFlows.clear(); udpFlows.clear()
        Speed.saveTun(this)
        try {
            if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE)
            else @Suppress("DEPRECATION") stopForeground(true)
        } catch (e: Exception) {}
        Ui.changed()
    }

    private fun tunWrite(pkt: ByteArray) {
        val out = tunOut ?: return
        synchronized(tunWriteLock) {
            try { out.write(pkt); Speed.addTun(this, pkt.size) } catch (e: Exception) {}
        }
    }

    private fun tunLoop(fd: ParcelFileDescriptor) {
        val input = FileInputStream(fd.fileDescriptor)
        val buf = ByteArray(32767)
        while (engineOn) {
            val n = try { input.read(buf) } catch (e: Exception) { -1 }
            if (n <= 0) break
            Speed.addTun(this, n)
            val p = VpnPure.parse(buf, n) ?: continue
            try {
                if (p.proto == 6) handleTcp(p) else handleUdp(p)
            } catch (e: Exception) {}
        }
        if (engineOn) { // النفق قفل من النظام
            engineOn = false; Speed.running = false
            Speed.revoked(this)
            stopSelf()
        }
    }

    private fun cleanupLoop() {
        while (engineOn) {
            try { Thread.sleep(30_000) } catch (e: Exception) { return }
            val now = System.currentTimeMillis()
            for (f in tcpFlows.values) if (now - f.lastActive > 10 * 60_000L) { tcpFlows.remove(f.key); closeTcp(f) }
            for (f in udpFlows.values) if (now - f.lastActive > 90_000L) { udpFlows.remove(f.key); closeUdp(f) }
            Speed.saveTun(this)
        }
    }

    // ---------- TCP ----------
    private fun seqDiff(a: Long, b: Long): Long = (a - b).toInt().toLong() // فرق seq بـ32-bit

    private fun tcpSeg(f: TcpFlow, flags: Int, seq: Long, ack: Long, windowField: Int,
                       options: ByteArray?, data: ByteArray?, dataOff: Int = 0, dataLen: Int = 0): ByteArray {
        val optLen = options?.size ?: 0
        val seg = ByteArray(20 + optLen + dataLen)
        VpnPure.p16(seg, 0, f.sPort); VpnPure.p16(seg, 2, f.cPort)
        VpnPure.p32(seg, 4, seq); VpnPure.p32(seg, 8, ack)
        seg[12] = (((20 + optLen) / 4) shl 4).toByte()
        seg[13] = flags.toByte()
        VpnPure.p16(seg, 14, windowField)
        if (options != null) System.arraycopy(options, 0, seg, 20, optLen)
        if (data != null && dataLen > 0) System.arraycopy(data, dataOff, seg, 20 + optLen, dataLen)
        return VpnPure.build(f.v, 6, f.sIp, f.cIp, seg)
    }

    private fun advWindowField(f: TcpFlow): Int {
        val free = (262144 - f.queuedBytes.get()).coerceIn(0, 262144)
        return free shr 2 // wscale=2 في SYN-ACK
    }

    private fun sendAck(f: TcpFlow) {
        tunWrite(tcpSeg(f, 0x10, f.serverSeq, f.writtenSeq, advWindowField(f), null, null))
    }

    private fun handleTcp(p: VpnPure.Pkt) {
        if (p.len < 20) return
        val b = p.buf; val o = p.off
        val cPort = VpnPure.u16(b, o); val sPort = VpnPure.u16(b, o + 2)
        val seq = VpnPure.u32(b, o + 4); val ack = VpnPure.u32(b, o + 8)
        val headLen = ((b[o + 12].toInt() shr 4) and 0xF) * 4
        if (headLen < 20 || headLen > p.len) return
        val flags = b[o + 13].toInt() and 0xFF
        val window = VpnPure.u16(b, o + 14)
        val dataOff = o + headLen; val dataLen = p.len - headLen
        val key = "t" + p.v + VpnPure.hex(p.src) + ":" + cPort + ">" + VpnPure.hex(p.dst) + ":" + sPort
        var f = tcpFlows[key]
        if (flags and 0x04 != 0) { // RST
            if (f != null) { tcpFlows.remove(key); closeTcp(f) }
            return
        }
        if (flags and 0x02 != 0 && flags and 0x10 == 0) { // SYN
            if (f != null && !f.closed) return // إعادة SYN أثناء الاتصال
            f = TcpFlow(key, p.v, p.src, cPort, p.dst, sPort)
            f.clientIsn = seq; f.expectSeq = (seq + 1) and 0xFFFFFFFFL; f.writtenSeq = f.expectSeq
            f.serverSeq = rnd.nextInt().toLong() and 0xFFFFFFFFL
            f.clientAcked = f.serverSeq
            f.clientWindow = window.toLong()
            // خيارات SYN: MSS + window scale
            var i = o + 20; val optEnd = o + headLen
            while (i < optEnd) {
                val kind = b[i].toInt() and 0xFF
                if (kind == 0) break
                if (kind == 1) { i++; continue }
                if (i + 1 >= optEnd) break
                val l = b[i + 1].toInt() and 0xFF
                if (l < 2 || i + l > optEnd) break
                if (kind == 2 && l == 4) f.clientMss = VpnPure.u16(b, i + 2).coerceIn(512, if (p.v == 4) 1460 else 1440)
                if (kind == 3 && l == 3) f.clientWscale = (b[i + 2].toInt() and 0xFF).coerceAtMost(14)
                i += l
            }
            tcpFlows[key] = f
            val flow = f
            pool.execute { connectTcp(flow) }
            return
        }
        if (f == null || f.closed) {
            // باكت لاتصال مش موجود: RST علشان التطبيق ميعلّقش
            val tmp = TcpFlow(key, p.v, p.src, cPort, p.dst, sPort)
            tunWrite(tcpSeg(tmp, 0x14, ack, (seq + dataLen + if (flags and 0x01 != 0) 1 else 0) and 0xFFFFFFFFL, 0, null, null))
            return
        }
        f.lastActive = System.currentTimeMillis()
        if (flags and 0x10 != 0) { // ACK: نافذة العميل + اللي وصله
            synchronized(f.lock) {
                if (seqDiff(ack, f.clientAcked) > 0) f.clientAcked = ack
                f.clientWindow = window.toLong() shl f.clientWscale
                f.lock.notifyAll()
            }
            if (f.finToClient && seqDiff(ack, f.serverSeq) >= 0 && f.finFromClient) {
                tcpFlows.remove(key); closeTcp(f); return
            }
        }
        if (dataLen > 0 && f.established) {
            var off = dataOff; var len = dataLen; var s = seq
            val dup = seqDiff(f.expectSeq, s)
            if (dup > 0) { // جزء أو كلها إعادة: نشيل اللي عندنا
                if (dup >= len) { sendAck(f); return }
                off += dup.toInt(); len -= dup.toInt(); s = f.expectSeq
            }
            if (seqDiff(s, f.expectSeq) != 0L) { sendAck(f); return } // فجوة: اطلب إعادة بـdup ACK
            if (f.queuedBytes.get() > 512 * 1024) { sendAck(f); return } // الطابور مليان: العميل هيعيد
            val chunk = b.copyOfRange(off, off + len)
            f.expectSeq = (f.expectSeq + len) and 0xFFFFFFFFL
            f.queuedBytes.addAndGet(len)
            f.queue.offer(chunk)
        }
        if (flags and 0x01 != 0 && !f.finFromClient) { // FIN
            val finSeq = (seq + dataLen) and 0xFFFFFFFFL
            if (seqDiff(finSeq, f.expectSeq) == 0L) {
                f.finFromClient = true
                f.expectSeq = (f.expectSeq + 1) and 0xFFFFFFFFL
                f.queue.offer(null)
            } else sendAck(f)
        }
    }

    private fun connectTcp(f: TcpFlow) {
        try {
            protect(f.sock)
            f.sock.tcpNoDelay = true
            try { f.sock.receiveBufferSize = 256 * 1024 } catch (e: Exception) {}
            f.sock.connect(InetSocketAddress(InetAddress.getByAddress(f.sIp), f.sPort), 15_000)
        } catch (e: Exception) {
            tcpFlows.remove(f.key)
            if (!f.closed) tunWrite(tcpSeg(f, 0x14, f.serverSeq, f.expectSeq, 0, null, null)) // RST+ACK
            closeTcp(f); return
        }
        if (f.closed) { closeTcp(f); return }
        f.established = true
        // SYN-ACK: MSS + wscale=2
        val mss = if (f.v == 4) 1460 else 1440
        val opts = byteArrayOf(2, 4, (mss shr 8).toByte(), mss.toByte(), 3, 3, 2, 1)
        tunWrite(tcpSeg(f, 0x12, f.serverSeq, f.expectSeq, 65535, opts, null))
        f.serverSeq = (f.serverSeq + 1) and 0xFFFFFFFFL
        synchronized(f.lock) { f.clientAcked = (f.serverSeq - 1) and 0xFFFFFFFFL }
        pool.execute { tcpWriter(f) }
        pool.execute { tcpReader(f) }
    }

    /** عميل → سيرفر: هنا تحديد الرفع، والـACK بعد الكتابة فالنافذة هي اللي بتخنق العميل */
    private fun tcpWriter(f: TcpFlow) {
        try {
            val out = f.sock.getOutputStream()
            while (!f.closed) {
                val chunk = f.queue.take()
                if (chunk == null) { // FIN من العميل (أو قفلنا الاتصال)
                    if (f.closed) return
                    try { f.sock.shutdownOutput() } catch (e: Exception) {}
                    f.writtenSeq = f.expectSeq
                    sendAck(f)
                    return
                }
                upBucket.acquire(chunk.size + 40)
                out.write(chunk); out.flush()
                f.queuedBytes.addAndGet(-chunk.size)
                f.writtenSeq = (f.writtenSeq + chunk.size) and 0xFFFFFFFFL
                f.lastActive = System.currentTimeMillis()
                sendAck(f)
            }
        } catch (e: Exception) {
            if (!f.closed) { tcpFlows.remove(f.key); tunWrite(tcpSeg(f, 0x14, f.serverSeq, f.writtenSeq, 0, null, null)); closeTcp(f) }
        }
    }

    /** سيرفر → عميل: هنا تحديد التنزيل، وبنحترم نافذة العميل (النفق محلي فمفيش فقد/إعادة) */
    private fun tcpReader(f: TcpFlow) {
        val buf = ByteArray(f.clientMss)
        try {
            val input = f.sock.getInputStream()
            while (!f.closed) {
                val n = input.read(buf)
                if (n < 0) break
                if (n == 0) continue
                // استنى نافذة العميل
                synchronized(f.lock) {
                    while (!f.closed && seqDiff(f.serverSeq, f.clientAcked) + n > maxOf(f.clientWindow, 16384L)) {
                        try { f.lock.wait(1000) } catch (e: Exception) { return }
                    }
                }
                if (f.closed) return
                downBucket.acquire(n + 40)
                tunWrite(tcpSeg(f, 0x18, f.serverSeq, f.writtenSeq, advWindowField(f), null, buf, 0, n)) // PSH+ACK
                f.serverSeq = (f.serverSeq + n) and 0xFFFFFFFFL
                f.lastActive = System.currentTimeMillis()
            }
        } catch (e: Exception) {}
        if (!f.closed) {
            f.finToClient = true
            tunWrite(tcpSeg(f, 0x11, f.serverSeq, f.writtenSeq, advWindowField(f), null, null)) // FIN+ACK
            f.serverSeq = (f.serverSeq + 1) and 0xFFFFFFFFL
            if (f.finFromClient) {
                // ادّي العميل فرصة يعمل ACK وبعدين اقفل
                pool.execute { try { Thread.sleep(5000) } catch (e: Exception) {}; tcpFlows.remove(f.key); closeTcp(f) }
            }
        }
    }

    private fun closeTcp(f: TcpFlow) {
        f.closed = true
        f.queue.offer(null) // صحّي خيط الكتابة علشان يخرج
        synchronized(f.lock) { f.lock.notifyAll() }
        try { f.sock.close() } catch (e: Exception) {}
    }

    // ---------- UDP ----------
    private fun handleUdp(p: VpnPure.Pkt) {
        if (p.len < 8) return
        val b = p.buf; val o = p.off
        val cPort = VpnPure.u16(b, o); val sPort = VpnPure.u16(b, o + 2)
        val ulen = VpnPure.u16(b, o + 4)
        if (ulen < 8 || ulen > p.len) return
        val data = b.copyOfRange(o + 8, o + ulen)
        val key = "u" + p.v + VpnPure.hex(p.src) + ":" + cPort + ">" + VpnPure.hex(p.dst) + ":" + sPort
        var f = udpFlows[key]
        if (f == null || f.closed) {
            f = UdpFlow(key, p.v, p.src, cPort, p.dst, sPort)
            try {
                protect(f.sock)
                f.sock.connect(InetSocketAddress(InetAddress.getByAddress(f.sIp), f.sPort))
            } catch (e: Exception) { return }
            udpFlows[key] = f
            val flow = f
            pool.execute { udpReader(flow) }
        }
        f.lastActive = System.currentTimeMillis()
        val flow = f
        try {
            flow.sendQ.execute {
                upBucket.acquire(data.size + 28)
                try { flow.sock.send(DatagramPacket(data, data.size)) } catch (e: Exception) {}
            }
        } catch (e: Exception) {}
    }

    private fun udpReader(f: UdpFlow) {
        val buf = ByteArray(32767)
        while (!f.closed && engineOn) {
            val pkt = DatagramPacket(buf, buf.size)
            try { f.sock.receive(pkt) } catch (e: Exception) { break }
            downBucket.acquire(pkt.length + 28)
            val seg = ByteArray(8 + pkt.length)
            VpnPure.p16(seg, 0, f.sPort); VpnPure.p16(seg, 2, f.cPort); VpnPure.p16(seg, 4, seg.size)
            System.arraycopy(buf, 0, seg, 8, pkt.length)
            tunWrite(VpnPure.build(f.v, 17, f.sIp, f.cIp, seg))
            f.lastActive = System.currentTimeMillis()
        }
        udpFlows.remove(f.key)
        closeUdp(f)
    }

    private fun closeUdp(f: UdpFlow) {
        f.closed = true
        try { f.sock.close() } catch (e: Exception) {}
        try { f.sendQ.shutdownNow() } catch (e: Exception) {}
    }
}

object Browsers {
    // view id لشريط العنوان في كل متصفح (لو اتغير في نسخة جديدة → بندوّر بالطريقة العامة تحت)
    val IDS: Map<String, List<String>> = mapOf(
        "com.android.chrome" to listOf("url_bar", "search_box_text"),
        "com.chrome.beta" to listOf("url_bar"), "com.chrome.dev" to listOf("url_bar"), "com.chrome.canary" to listOf("url_bar"),
        "com.sec.android.app.sbrowser" to listOf("location_bar_edit_text", "custom_tab_toolbar_url_bar_text"),
        "com.sec.android.app.sbrowser.beta" to listOf("location_bar_edit_text"),
        "org.mozilla.firefox" to listOf("mozac_browser_toolbar_url_view", "url_bar_title"),
        "org.mozilla.firefox_beta" to listOf("mozac_browser_toolbar_url_view"),
        "org.mozilla.fenix" to listOf("mozac_browser_toolbar_url_view"),
        "org.mozilla.focus" to listOf("mozac_browser_toolbar_url_view", "display_url"),
        "com.microsoft.emmx" to listOf("url_bar"),
        "com.opera.browser" to listOf("url_field", "url_bar"), "com.opera.mini.native" to listOf("url_field"), "com.opera.gx" to listOf("url_field"),
        "com.brave.browser" to listOf("url_bar"),
        "com.kiwibrowser.browser" to listOf("url_bar"), "com.vivaldi.browser" to listOf("url_bar"),
        "com.duckduckgo.mobile.android" to listOf("omnibarTextInput"),
        "com.yandex.browser" to listOf("bro_omnibar_address_title_text"),
        "com.mi.globalbrowser" to listOf("url", "search_hint", "title_bar_url"), "com.android.browser" to listOf("url", "search_hint"),
        "com.UCMobile.intl" to listOf("titlebar_url", "url"), "com.uc.browser.en" to listOf("titlebar_url"),
        "com.huawei.browser" to listOf("url", "search_bar"), "com.heytap.browser" to listOf("url_bar", "search_text"),
        "com.coloros.browser" to listOf("url_bar"), "com.transsion.phoenix" to listOf("url_bar"),
        "com.vivo.browser" to listOf("url_bar", "address_bar"), "com.hihonor.browser" to listOf("url_bar", "address_bar"),
        "org.chromium.chrome" to listOf("url_bar"), "com.opera.touch" to listOf("url_field", "url_bar"),
        "com.microsoft.emmx.beta" to listOf("url_bar"), "com.microsoft.emmx.dev" to listOf("url_bar"),
        "com.brave.browser_beta" to listOf("url_bar"), "com.brave.browser_nightly" to listOf("url_bar"),
    )

    val NAMES: Map<String, String> = mapOf(
        "com.android.chrome" to "Chrome", "com.chrome.beta" to "Chrome", "com.chrome.dev" to "Chrome", "com.chrome.canary" to "Chrome",
        "com.sec.android.app.sbrowser" to "Samsung Internet", "com.sec.android.app.sbrowser.beta" to "Samsung Internet",
        "org.mozilla.firefox" to "Firefox", "org.mozilla.firefox_beta" to "Firefox", "org.mozilla.fenix" to "Firefox", "org.mozilla.focus" to "Firefox Focus",
        "com.microsoft.emmx" to "Edge", "com.opera.browser" to "Opera", "com.opera.mini.native" to "Opera Mini", "com.opera.gx" to "Opera GX",
        "com.brave.browser" to "Brave", "com.kiwibrowser.browser" to "Kiwi", "com.vivaldi.browser" to "Vivaldi",
        "com.duckduckgo.mobile.android" to "DuckDuckGo", "com.yandex.browser" to "Yandex",
        "com.mi.globalbrowser" to "Mi Browser", "com.android.browser" to "المتصفح", "com.UCMobile.intl" to "UC", "com.uc.browser.en" to "UC",
        "com.huawei.browser" to "Huawei Browser", "com.heytap.browser" to "متصفح أوبو", "com.coloros.browser" to "متصفح أوبو", "com.transsion.phoenix" to "Phoenix",
        "com.vivo.browser" to "متصفح فيفو", "com.hihonor.browser" to "متصفح هونر",
        "org.chromium.chrome" to "Chromium", "com.opera.touch" to "Opera Touch",
        "com.microsoft.emmx.beta" to "Edge", "com.microsoft.emmx.dev" to "Edge",
        "com.brave.browser_beta" to "Brave", "com.brave.browser_nightly" to "Brave",
    )

    fun name(pkg: String) = NAMES[pkg] ?: pkg

    fun readAddress(root: AccessibilityNodeInfo, pkg: String): String? {
        var first: String? = null
        for (id in IDS[pkg] ?: emptyList()) {
            val l = try { root.findAccessibilityNodeInfosByViewId("$pkg:id/$id") } catch (e: Exception) { null } ?: continue
            for (n in l) {
                val focused = n.isFocused && n.isEditable
                // بعض المتصفحات بتحط العنوان في الوصف مش في النص.
                // متصفح قديم ممكن يسيب شريط العنوان مركّز بعد التحميل: لو النص موقع محظور فعلًا نقفله،
                // لكن ما نسجلش موقع لسه بيتكتب. ولو خانة بحث رجّعت موقع تاني، المحظور يكسب.
                for (t in listOf(n.text?.toString(), n.contentDescription?.toString())) {
                    val r = if (t == null) null else Pure.parseAddress(t)
                    if (r != null && (!focused || Pure.hostBlocked(r.first, Rules.sites))) {
                        if (Pure.hostBlocked(r.first, Rules.sites)) return t
                        if (first == null) first = t
                    }
                }
            }
        }
        return first ?: scan(root)
    }

    /** كروم القديم على أندرويد 5.1: شريط العنوان ممكن يختفي من الشجرة أو يبقى فاضي
     *  والصفحة مفتوحة. بندوّر في نصوص النافذة على دومين محظور مكتوب صراحة كرابط
     *  (youtube.com / m.youtube.com / youtu.be...) — مش كلمة يوتيوب لوحدها، علشان
     *  بحث جوجل عن يوتيوب ما يتقفلش. للحظر بس، من غير تسجيل أي موقع. */
    fun blockedHostInTree(root: AccessibilityNodeInfo, sites: Collection<String>): String? {
        if (sites.isEmpty()) return null
        val q = ArrayDeque<AccessibilityNodeInfo>(); q.add(root)
        var seen = 0
        while (q.isNotEmpty() && seen < 1200) {
            val n = q.removeFirst(); seen++
            for (x in listOf(n.text?.toString(), n.contentDescription?.toString())) {
                if (x == null || x.length > 500) continue
                for (tok in x.split(Regex("\\s+"))) {
                    val clean = tok.trim().trim('(', ')', '[', ']', ',', '،', ';', ':', '<', '>', '\'', '"')
                    if (!clean.contains('.')) continue
                    val r = Pure.parseAddress(clean) ?: continue
                    if (Pure.hostBlocked(r.first, sites)) return r.first
                }
            }
            for (k in 0 until n.childCount) { val ch = try { n.getChild(k) } catch (e: Exception) { null }; if (ch != null) q.add(ch) }
        }
        return null
    }

    /** طريقة عامة: أي خانة اسمها فيه url/address/location/omnibar أو خانة كتابة فيها نص شكله موقع */
    private fun scan(root: AccessibilityNodeInfo): String? {
        val q = ArrayDeque<AccessibilityNodeInfo>(); q.add(root)
        var seen = 0; var fallback: String? = null
        while (q.isNotEmpty() && seen < 300) {
            val n = q.removeFirst(); seen++
            val id = (n.viewIdResourceName ?: "").lowercase(Locale.ROOT)
            val t = n.text?.toString()
            val focused = n.isFocused && n.isEditable
            if (id.contains("url") || id.contains("address") || id.contains("location") || id.contains("omnibar")) {
                for (x in listOf(t, n.contentDescription?.toString())) {
                    val r = if (x == null) null else Pure.parseAddress(x)
                    if (r != null && (!focused || Pure.hostBlocked(r.first, Rules.sites))) return x
                }
            } else if (!focused && t != null && fallback == null && (n.className?.toString() ?: "").contains("EditText") && Pure.parseAddress(t) != null) fallback = t
            for (k in 0 until n.childCount) { val ch = try { n.getChild(k) } catch (e: Exception) { null }; if (ch != null) q.add(ch) }
        }
        return fallback
    }

    /** حظر بس بره المتصفحات المعروفة (نافذة متصفح جوه تطبيق / PWA / متصفح مش في القايمة):
     *  شريط عنوان صريح بس — اسم الخانة شريط عنوان ومكانها فوق أو تحت الشاشة — علشان أي نص
     *  شكله رابط جوه تطبيق عادي (محادثة مثلًا) ميقفلش التطبيق. مفيش تسجيل من هنا خالص. */
    private val STRICT_IDS = listOf("url_bar", "address_bar", "omnibar", "location_bar", "url_field", "toolbar_url", "bro_omnibar")
    fun strictAddress(root: AccessibilityNodeInfo): String? {
        val scr = Rect(); root.getBoundsInScreen(scr)
        val hgt = scr.height()
        val topLim = if (hgt > 0) scr.top + (hgt * 0.30).toInt() else Int.MAX_VALUE
        val botLim = if (hgt > 0) scr.top + (hgt * 0.72).toInt() else Int.MAX_VALUE
        val q = ArrayDeque<AccessibilityNodeInfo>(); q.add(root)
        var seen = 0
        while (q.isNotEmpty() && seen < 300) {
            val n = q.removeFirst(); seen++
            val id = (n.viewIdResourceName ?: "").lowercase(Locale.ROOT)
            if (STRICT_IDS.any { id.contains(it) } && !(n.isFocused && n.isEditable)) {
                val b = Rect(); n.getBoundsInScreen(b)
                if (b.bottom in 1..topLim || b.top >= botLim)
                    for (x in listOf(n.text?.toString(), n.contentDescription?.toString()))
                        if (x != null && Pure.parseAddress(x) != null) return x
            }
            for (k in 0 until n.childCount) { val ch = try { n.getChild(k) } catch (e: Exception) { null }; if (ch != null) q.add(ch) }
        }
        return null
    }
}

// ====================== الشاشة ======================
// ====================== 1.6: تحديث التطبيق من GitHub (آخر Release في نفس الريبو) ======================
// بيدوّر بهدوء أول ما التطبيق يفتح (وكل ~6 ساعات وهو مفتوح) — طلب واحد بس. لو في نسخة أحدث فيها APK:
// «في تحديث جديد vX — حدّث دلوقتي» (حدّث / بعدين). مبيثبتش لوحده: شاشة التثبيت بتاعة أندرويد هي اللي بتسأل.
// لو التنزيل فشل بيفتح لينك التحديث في المتصفح. مفيش VPN ومفيش أي بيانات بتتبعت — بس بيسأل GitHub عن آخر نسخة.

/** مقارنة النسخ (منطق صافي من غير أندرويد — عليه اختبارات). التاج v1.6.N والنسخة المتثبتة 1.6.N (N = رقم البناء = versionCode) */
object UpdVer {
    /** الأرقام بس: "v1.6.12" → [1, 6, 12] */
    fun nums(s: String?): IntArray {
        if (s == null) return IntArray(0)
        val p = s.split(Regex("[^0-9]+")).filter { it.isNotEmpty() }
        return IntArray(p.size) { i -> p[i].take(9).toIntOrNull() ?: 0 }
    }

    /** >0 لو a أحدث من b — رقم رقم (1.6.10 أحدث من 1.6.9) */
    fun compare(a: String?, b: String?): Int {
        val x = nums(a); val y = nums(b)
        for (i in 0 until maxOf(x.size, y.size)) {
            val u = if (i < x.size) x[i] else 0; val v = if (i < y.size) y[i] else 0
            if (u != v) return if (u < v) -1 else 1
        }
        return 0
    }

    /** النسخة اللي على GitHub أحدث من المتثبتة؟ */
    fun newer(remoteTag: String?, curName: String?, curCode: Long): Boolean {
        val r = nums(remoteTag)
        if (r.isEmpty()) return false
        if (nums(curName).isNotEmpty()) return compare(remoteTag, curName) > 0
        return r[r.size - 1] > curCode
    }
}

/** مزوّد ملفات صغير (بدل androidx FileProvider) — بيدّي شاشة التثبيت ملف التحديث بس (ملفات .apk في cache/upd) */
class UpdFiles : android.content.ContentProvider() {
    companion object {
        const val AUTH = "com.a2r.link.upd"
        fun uriFor(f: File): Uri = Uri.parse("content://$AUTH/" + Uri.encode(f.name))
    }
    private fun fileOf(uri: Uri): File? {
        val c = context ?: return null
        val n = uri.lastPathSegment ?: return null
        if (n.contains('/') || n.startsWith(".") || !n.endsWith(".apk")) return null
        val f = File(File(c.cacheDir, "upd"), n)
        return if (f.isFile) f else null
    }
    override fun onCreate(): Boolean = true
    override fun getType(uri: Uri): String = Upd.MIME
    override fun openFile(uri: Uri, mode: String): android.os.ParcelFileDescriptor? {
        if (mode != "r") throw java.io.FileNotFoundException("read only")
        val f = fileOf(uri) ?: throw java.io.FileNotFoundException(uri.toString())
        return android.os.ParcelFileDescriptor.open(f, android.os.ParcelFileDescriptor.MODE_READ_ONLY)
    }
    override fun query(uri: Uri, proj: Array<out String>?, sel: String?, args: Array<out String>?, sort: String?): android.database.Cursor? {
        val f = fileOf(uri) ?: return null
        val cols = arrayOf(android.provider.OpenableColumns.DISPLAY_NAME, android.provider.OpenableColumns.SIZE)
        val c = android.database.MatrixCursor(cols, 1)
        c.addRow(arrayOf<Any>(f.name, f.length()))
        return c
    }
    override fun insert(uri: Uri, v: ContentValues?): Uri? = null
    override fun delete(uri: Uri, sel: String?, args: Array<out String>?): Int = 0
    override fun update(uri: Uri, v: ContentValues?, sel: String?, args: Array<out String>?): Int = 0
}

class Upd(private val act: Activity) {
    companion object {
        const val OWNER = "a2ra2r"
        const val REPO = "A2R-Link"
        const val API = "https://api.github.com/repos/$OWNER/$REPO/releases/latest"
        const val WEB = "https://github.com/$OWNER/$REPO/releases/latest"
        const val APK_NAME = "A2R-Link.apk" // اسم الملف في الـRelease (من build.yml)
        const val EVERY = 6L * 60 * 60 * 1000
        const val MIME = "application/vnd.android.package-archive"
    }

    @Volatile private var busy = false
    // ✕ في الشريط: إخفاء للجلسة دي بس (زي A2R Contacts) — الملف والحالة
    // بيفضلوا في التنزيلات، والشريط بيرجع مع فتح التطبيق تاني.
    @Volatile private var dismissedTag: String? = null
    @Volatile var downloading = false
    @Volatile var bannerError: String? = null
    /** الشاشة الرئيسية بترسم الشريط لما الحالة تتغير */
    var onBannerChanged: (() -> Unit)? = null
    private fun publishBanner() { act.runOnUiThread { onBannerChanged?.invoke() } }
    val bannerTag: String? get() = tag
    val bannerSame: Boolean get() = svTag == tag && tag != null
    val bannerVisible: Boolean
        get() = tag != null && apkUrl != null && dismissedTag != tag &&
            UpdVer.newer(tag, curName(), curCode())
    fun dismissBanner() { dismissedTag = tag; publishBanner() }
    fun cancelDownload() { cancelDl = true }
    fun bannerAction() {
        val t = tag ?: return
        if (downloading) return
        dismissedTag = null
        if (svTag == t && kind == 2) {
            // التثبيت من الملف اللي نزل (من غير تنزيل تاني) + إعادة فحص
            Thread({
                val f = readyFile ?: cacheCopy()
                if (f != null && f.exists() && validApk(f)) {
                    readyFile = f; bannerError = null; publishBanner()
                    act.runOnUiThread { install(f) }
                } else {
                    deleteSaved()
                    bannerError = "الملف مش هيتسطب، نزّله تاني."
                    publishBanner()
                }
            }, "a2r-upd-verify").start()
        } else download()
    }
    fun bannerBrowser() { openBrowser(apkUrl ?: pageUrl ?: WEB) }
    fun bannerTitle(): String {
        val v = vTag(tag ?: "")
        return when {
            downloading -> "بينزّل التحديث $v… " + pct() + "% من الحجم"
            svTag == tag && kind == 2 -> "التحديث $v اتنزل"
            svTag == tag && kind == 1 -> "التحديث $v نزل منه " + pct() + "% وموجود في التنزيلات"
            else -> "فيه نسخة جديدة $v"
        }
    }
    fun bannerButton(): String = when {
        svTag == tag && kind == 2 -> "تثبيت"
        svTag == tag && kind == 1 -> "استكمال التحميل " + pct() + "%"
        bannerError != null -> "حاول تاني"
        else -> "تحديث"
    }
    fun bannerSizeLine(): String {
        fun mb(b: Long): String = when {
            b <= 0 -> "0 كيلو"
            b >= 1024 * 1024 -> String.format(Locale.ROOT, "%.1f ميجا", b / (1024.0 * 1024.0))
            else -> (b / 1024).toString() + " كيلو"
        }
        return if (svTotal > 0) mb(svGot) + " من " + mb(svTotal) else mb(svGot)
    }
    private var lastCheck = 0L
    private var tag: String? = null; private var apkUrl: String? = null; private var pageUrl: String? = null
    private var apkSize = -1L
    private var pendingInstall: File? = null   // مستني إذن «تثبيت تطبيقات غير معروفة» (أندرويد 8+)
    // updresume: التنزيل بيتحفظ في «التنزيلات» باسم فيه النسخة وبيكمل بـ Range بعد قفل التطبيق
    @Volatile var kind = 0   // 0 مفيش، 1 ناقص (استكمال)، 2 كامل ومتفحص (تثبيت)
    @Volatile private var svTag = ""; @Volatile private var svUrl = ""; @Volatile private var svTotal = 0L
    @Volatile private var svGot = 0L; @Volatile private var svUri = ""; @Volatile private var svPath = ""
    @Volatile private var svName = ""; @Volatile private var svEtag = ""; @Volatile private var svDone = false
    @Volatile private var readyFile: File? = null
    private var pendingDl = false
    @Volatile private var cancelDl = false
    /** الشاشة بتقول هل ينفع نسأل دلوقتي (الشاشة الرئيسية بس، مش وسط شغل) */
    var canAsk: () -> Boolean = { true }

    init {
        cleanOld()
        loadState()   // updresume: زرار الإعدادات يقول «تثبيت»/«استكمال التحميل X%» من أول ما يفتح
        if (svTag.isNotEmpty() && UpdVer.newer(svTag, curName(), curCode())) {
            tag = svTag; apkUrl = svUrl; apkSize = svTotal; kind = if (svDone) 2 else 1
        }
    }

    // ---------------- النسخة ----------------
    fun curName(): String = try { act.packageManager.getPackageInfo(act.packageName, 0).versionName ?: "" } catch (t: Throwable) { "" }
    @Suppress("DEPRECATION")
    fun curCode(): Long = try {
        val pi = act.packageManager.getPackageInfo(act.packageName, 0)
        if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode else pi.versionCode.toLong()
    } catch (t: Throwable) { 0L }

    // ---------------- الشبكة ----------------
    @Suppress("DEPRECATION")
    private fun online(): Boolean = try {
        val cm = act.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager?
        cm?.activeNetworkInfo?.isConnected == true
    } catch (t: Throwable) { true }

    // جذور شهادات عامة (base64 DER) — أندرويد ٥ ناقصه جذر سيرفر ملفات GitHub
    // (release-assets.githubusercontent.com: «Trust anchor for certification path not found»)،
    // فتنزيل التحديث كان بيفشل دايمًا على أندرويد 5.1. زي A2R Kids بالظبط:
    // فحص النظام الأول، ولو رفض بس نجرّب الجذور العامة اللي جوه التطبيق.
    // التحقق من اسم السيرفر زي ما هو، والملف بيتفحص باسم الحزمة والتوقيع قبل التسطيب.
    val ROOTS = arrayOf(
        /* ISRG_Root_X1 */ "MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAwTzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2VhcmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygch77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6UA5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sWT8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyHB5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UCB5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUvKBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWnOlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTnjh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbwqHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CIrU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkqhkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZLubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KKNFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7UrTkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdCjNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVcoyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPAmRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57demyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=",
        /* ISRG_Root_X2 */ "MIICGzCCAaGgAwIBAgIQQdKd0XLq7qeAwSxs6S+HUjAKBggqhkjOPQQDAzBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMjAeFw0yMDA5MDQwMDAwMDBaFw00MDA5MTcxNjAwMDBaME8xCzAJBgNVBAYTAlVTMSkwJwYDVQQKEyBJbnRlcm5ldCBTZWN1cml0eSBSZXNlYXJjaCBHcm91cDEVMBMGA1UEAxMMSVNSRyBSb290IFgyMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEzZvVn4CDCuwJSvMWSj5cz3es3mcFDR0HttwW+1qLFNvicWDEukWVEYmO6gbf9yoWHKS5xcUy4APgHoIYOIvXRdgKam7mAHf7AlF9ItgKbppbd9/w+kHsOdx1ymgHDB/qo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUfEKWrt5LSDv6kviejM9ti6lyN5UwCgYIKoZIzj0EAwMDaAAwZQIwe3lORlCEwkSHRhtFcP9Ymd70/aTSVaYgLXTWNLxBo1BfASdWtL4ndQavEi51mI38AjEAi/V3bNTIZargCyzuFJ0nN6T5U6VR5CmD1/iQMVtCnwr1/q4AaOeMSQ+2b1tbFfLn",
        /* USERTrust_RSA_Certification_Authority */ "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",
        /* USERTrust_ECC_Certification_Authority */ "MIICjzCCAhWgAwIBAgIQXIuZxVqUxdJxVt7NiYDMJjAKBggqhkjOPQQDAzCBiDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCk5ldyBKZXJzZXkxFDASBgNVBAcTC0plcnNleSBDaXR5MR4wHAYDVQQKExVUaGUgVVNFUlRSVVNUIE5ldHdvcmsxLjAsBgNVBAMTJVVTRVJUcnVzdCBFQ0MgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkwHhcNMTAwMjAxMDAwMDAwWhcNMzgwMTE4MjM1OTU5WjCBiDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCk5ldyBKZXJzZXkxFDASBgNVBAcTC0plcnNleSBDaXR5MR4wHAYDVQQKExVUaGUgVVNFUlRSVVNUIE5ldHdvcmsxLjAsBgNVBAMTJVVTRVJUcnVzdCBFQ0MgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQarFRaqfloI+d61SRvU8Za2EurxtW20eZzca7dnNYMYf3boIkDuAUU7FfO7l0/4iGzzvfUinngo4N+LZfQYcTxmdwlkWOrfzCjtHDix6EznPO/LlxTsV+zfTJ/ijTjeXmjQjBAMB0GA1UdDgQWBBQ64QmG1M8ZwpZ2dEl23OA1xmNjmjAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAwNoADBlAjA2Z6EWCNzklwBBHU6+4WMBzzuqQhFkoJ2UOQIReVx7Hfpkue4WQrO/isIJxOzksU0CMQDpKmFHjFJKS04YcPbWRNZu9YO6bVi9JNlWSOrvxKJGgYhqOkbRqZtNyWHa0V1Xahg=",
        /* Sectigo_Public_Server_Authentication_Root_R46 */ "MIIFijCCA3KgAwIBAgIQdY39i658BwD6qSWn4cetFDANBgkqhkiG9w0BAQwFADBfMQswCQYDVQQGEwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMTYwNAYDVQQDEy1TZWN0aWdvIFB1YmxpYyBTZXJ2ZXIgQXV0aGVudGljYXRpb24gUm9vdCBSNDYwHhcNMjEwMzIyMDAwMDAwWhcNNDYwMzIxMjM1OTU5WjBfMQswCQYDVQQGEwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMTYwNAYDVQQDEy1TZWN0aWdvIFB1YmxpYyBTZXJ2ZXIgQXV0aGVudGljYXRpb24gUm9vdCBSNDYwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQCTvtU2UnXYASOgHEdCSe5jtrch/cSV1UgrJnwUUxDaef0rty2k1Cz66jLdScK5vQ9IPXtamFSvnl0xdE8H/FAh3aTPaE8bEmNtJZlMKpnzSDBh+oF8HqcIStw+KxwfGExxqjWMrfhu6DtK2eWUAtaJhBOqbchPM8xQljeSM9xfiOefVNlI8JhD1mb9nxc4Q8UBUQvX4yMPFF1bFOdLvt30yNoDN9HWOaEhUTCDsG3XME6WW5HwcCSrv0WBZEMNvSE6Lzzpng3LILVCJ8zab5vuZDCQOc2TZYEhMbUjUDM3IuM47fgxMMxF/mL50V0yeUKH32rMVhlATc6qu/m1dkmU8Sf4kaWD5QazYw6A3OASVYCmO2a0OYctyPDQ0RTp5A1NDvZdV3LFOxxHVp3i1fuBYYzMTYCQNFu31xR13NgESJ/AwSiItOkcyqex8Va3e0lMWeUgFaiEAin6OJRpmkkGj80feRQXEgyDet4fsZfu+Zd4KKTIRJLpfSYFplhym3kT2BFfrsU4YjRosoYwjviQYZ4ybPUHNs2iTG7sijbt8uaZFURww3y8nDnAtOFr94MlI1fZEoDlSfB1D++N6xybVCi0ITz8fAr/73trdf+LHaAZBav6+CuBQug4urv7qv094PPK306Xlynt8xhW6aWWrL3DkJiy4Pmi1KZHQ3xtzwIDAQABo0IwQDAdBgNVHQ4EFgQUVnNYZJX5khqwEioEYnmhQBWIIUkwDgYDVR0PAQH/BAQDAgGGMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEMBQADggIBAC9cmTz8Bl6MlC5w6tIyMY208FHVvArzZJ8HXtXBc2hkeqK5Duj5XYUtqDdFqij0lgVQYKlJfp/imTYpE0RHap1VIDzYm/EDMrraQKFz6oOht0SmDpkBm+S8f74TlH7Kph52gDY9hAaLMyZlbcp+nv4fjFg4exqDsQ+8FxG75gbMY/qB8oFM2gsQa6H61SilzwZAFv97fRheORKkU55+MkIQpiGRqRxOF3yEvJ+M0ejf5lG5Nkc/kLnHvALcWxxPDkjBJYOcCj+esQMzEhonrPcibCTRAUH4WAP+JWgiH5paPHxsnnVI84HxZmduTILA7rpXDhjvLpr3Etiga+kFpaHpaPi8TD8SHkXoUsCjvxInebnMMTzD9joiFgOgyY9mpFuiTdaBJQbpdqQACj7LzTWb4OE4y2BThihCQRxEV+ioratF4yUQvNs+ZUH7G6aXD+u5dHn5HrwdVw1Hr8Mvn4dGp+smWg9WY7ViYG4A++MnESLn/pmPNPW56MORcr3Ywx65LvKRRFHQV80MNNVIIb/bE/FmJUNS0nAiNs2fxBx1IK1jcmMGDw4nztJqDby1ORrp0XZ60Vzk50lJLVU3aPAaOpg+VBeHVOmmJ1CJeyAvP/+/oYtKR5j/K3tJPsMpRmAYQqszKbrAKbkTidOIijlBO8n9pu0f9GBj39ItVQGL",
        /* Sectigo_Public_Server_Authentication_Root_E46 */ "MIICOjCCAcGgAwIBAgIQQvLM2htpN0RfFf51KBC49DAKBggqhkjOPQQDAzBfMQswCQYDVQQGEwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMTYwNAYDVQQDEy1TZWN0aWdvIFB1YmxpYyBTZXJ2ZXIgQXV0aGVudGljYXRpb24gUm9vdCBFNDYwHhcNMjEwMzIyMDAwMDAwWhcNNDYwMzIxMjM1OTU5WjBfMQswCQYDVQQGEwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMTYwNAYDVQQDEy1TZWN0aWdvIFB1YmxpYyBTZXJ2ZXIgQXV0aGVudGljYXRpb24gUm9vdCBFNDYwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAR2+pmpbiDt+dd34wc7qNs9Xzjoq1WmVk/WSOrsfy2qw7LFeeyZYX8QeccCWvkEN/U0NSt3zn8gj1KjAIns1aeibVvjS5KToID1AZTc8GgHHs3u/iVStSBDHBv+6xnOQ6OjQjBAMB0GA1UdDgQWBBTRItpMWfFLXyY4qp3W7usNw/upYTAOBgNVHQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAwNnADBkAjAn7qRaqCG76UeXlImldCBteU/IvZNeWBj7LRoAasm4PdCkT0RHlAFWovgzJQxC36oCMB3q4S6ILuH5px0CMk7yn2xVdOOurvulGu7t0vzCAxHrRVxgED1cf5kDW21USAGKcw==",
        /* DigiCert_Global_Root_G2 */ "MIIDjjCCAnagAwIBAgIQAzrx5qcRqaC7KGSxHQn65TANBgkqhkiG9w0BAQsFADBhMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBHMjAeFw0xMzA4MDExMjAwMDBaFw0zODAxMTUxMjAwMDBaMGExCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xIDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IEcyMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuzfNNNx7a8myaJCtSnX/RrohCgiN9RlUyfuI2/Ou8jqJkTx65qsGGmvPrC3oXgkkRLpimn7Wo6h+4FR1IAWsULecYxpsMNzaHxmx1x7e/dfgy5SDN67sH0NO3Xss0r0upS/kqbitOtSZpLYl6ZtrAGCSYP9PIUkY92eQq2EGnI/yuum06ZIya7XzV+hdG82MHauVBJVJ8zUtluNJbd134/tJS7SsVQepj5WztCO7TG1F8PapspUwtP1MVYwnSlcUfIKdzXOS0xZKBgyMUNGPHgm+F6HmIcr9g+UQvIOlCsRnKPZzFBQ9RnbDhxSJITRNrw9FDKZJobq7nMWxM4MphQIDAQABo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQUTiJUIBiV5uNu5g/6+rkS7QYXjzkwDQYJKoZIhvcNAQELBQADggEBAGBnKJRvDkhj6zHd6mcY1Yl9PMWLSn/pvtsrF9+wX3N3KjITOYFnQoQj8kVnNeyIv/iPsGEMNKSuIEyExtv4NeF22d+mQrvHRAiGfzZ0JFrabA0UWTW98kndth/Jsw1HKj2ZL7tcu7XUIOGZX1NGFdtom/DzMNU+MeKNhJ7jitralj41E6Vf8PlwUHBHQRFXGU7Aj64GxJUTFy8bJZ918rGOmaFvE7FBcf6IKshPECBV1/MUReXgRPTqh5Uykw7+U0b6LJ3/iyK5S9kJRaTepLiaWN0bfVKfjllDiIGknibVb63dDcY3fe0Dkhvld1927jyNxF1WW6LZZm6zNTflMrY=",
        /* DigiCert_Global_Root_G3 */ "MIICPzCCAcWgAwIBAgIQBVVWvPJepDU1w6QP1atFcjAKBggqhkjOPQQDAzBhMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBHMzAeFw0xMzA4MDExMjAwMDBaFw0zODAxMTUxMjAwMDBaMGExCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xIDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IEczMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE3afZu4q4C/sLfyHS8L6+c/MzXRq8NOrexpu80JX28MzQC7phW1FGfp4tn+6OYwwX7Adw9c+ELkCDnOg/QW07rdOkFFk2eJ0DQ+4QE2xy3q6Ip6FrtUPOZ9wj/wMco+I+o0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQUs9tIpPmhxdiuNkHMEWNpYim8S8YwCgYIKoZIzj0EAwMDaAAwZQIxAK288mw/EkrRLTnDCgmXc/SINoyIJ7vmiI1Qhadj+Z4y3maTD/HMsQmP3Wyr+mt/oAIwOWZbwmSNuJ5Q3KjVSaLtx9zRSX8XAbjIho9OjIgrqJqpisXRAL34VOKa5Vt8sycX",
        /* GTS_Root_R1 */ "MIIFVzCCAz+gAwIBAgINAgPlk28xsBNJiGuiFzANBgkqhkiG9w0BAQwFADBHMQswCQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEUMBIGA1UEAxMLR1RTIFJvb3QgUjEwHhcNMTYwNjIyMDAwMDAwWhcNMzYwNjIyMDAwMDAwWjBHMQswCQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEUMBIGA1UEAxMLR1RTIFJvb3QgUjEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC2EQKLHuOhd5s73L+UPreVp0A8of2C+X0yBoJx9vaMf/vo27xqLpeXo4xL+Sv2sfnOhB2x+cWX3u+58qPpvBKJXqeqUqv4IyfLpLGcY9vXmX7wCl7raKb0xlpHDU0QM+NOsROjyBhsS+z8CZDfnWQpJSMHobTSPS5g4M/SCYe7zUjwTcLCeoiKu7rPWRnWr4+wB7CeMfGCwcDfLqZtbBkOtdh+JhpFAz2weaSUKK0PfyblqAj+lug8aJRT7oM6iCsVlgmy4HqMLnXWnOunVmSPlk9orj2XwoSPwLxAwAtcvfaHszVsrBhQf4TgTM2S0yDpM7xSma8ytSmzJSq0SPly4cpk9+aCEI3oncKKiPo4Zor8Y/kB+Xj9e1x3+naH+uzfsQ55lVe0vSbv1gHR6xYKu44LtcXFilWr06zqkUspzBmkMiVOKvFlRNACzqrOSbTqn3yDsEB750Orp2yjj32JgfpMpf/VjsPOS+C12LOORc92wO1AK/1TD7Cn1TsNsYqiA94xrcx36m97PtbfkSIS5r762DL8EGMUUXLeXdYWk70paDPvOmbsB4om3xPXV2V4J95eSRQAogB/mqghtqmxlbCluQ0WEdrHbEg8QOB+DVrNVjzRlwW5y0vtOUucxD/SVRNuJLDWcfr0wbrM7Rv1/oFB2ACYPTrIrnqYNxgFlQIDAQABo0IwQDAOBgNVHQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQU5K8rJnEaK0gnhS9SZizv8IkTcT4wDQYJKoZIhvcNAQEMBQADggIBAJ+qQibbC5u+/x6Wki4+omVKapi6Ist9wTrYggoGxval3sBOh2Z5ofmmWJyq+bXmYOfg6LEeQkEzCzc9zolwFcq1JKjPa7XSQCGYzyI0zzvFIoTgxQ6KfF2I5DUkzps+GlQebtuyh6f88/qBVRRiClmpIgUxPoLW7ttXNLwzldMXG+gnoot7TiYaelpkttGsN/H9oPM47HLwEXWdyzRSjeZ2axfG34arJ45JK3VmgRAhpuo+9K4l/3wV3s6MJT/KYnAK9y8JZgfIPxz88NtFMN9iiMG1D53Dn0reWVlHxYciNuaCp+0KueIHoI17eko8cdLiA6EfMgfdG+RCzgwARWGAtQsgWSl4vflVy2PFPEz0tv/bal8xa5meLMFrUKTX5hgUvYU/Z6tGn6D/Qqc6f1zLXbBwHSs09dR2CQzreExZBfMzQsNhFRAbd03OIozUhfJFfbdT6u9AWpQKXCBfTkBdYiJ23//OYb2MI3jSNwLgjt7RETeJ9r/tSQdirpLsQBqvFAnZ0E6yove+7u7Y/9waLd64NnHi/Hm3lCXRSHNboTXns5lndcEZOitHTtNCjv0xyBZm2tIMPNuzjsmhDYAPexZ3FL//2wmUspO8IFgV6dtxQ/PeEMMA3KgqlbbC1j+Qa3bbbP6MvPJwNQzcmRk13NfIRmPVNnGuV/u3gm3c",
        /* GTS_Root_R4 */ "MIICCTCCAY6gAwIBAgINAgPlwGjvYxqccpBQUjAKBggqhkjOPQQDAzBHMQswCQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEUMBIGA1UEAxMLR1RTIFJvb3QgUjQwHhcNMTYwNjIyMDAwMDAwWhcNMzYwNjIyMDAwMDAwWjBHMQswCQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEUMBIGA1UEAxMLR1RTIFJvb3QgUjQwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAATzdHOnaItgrkO4NcWBMHtLSZ37wWHO5t5GvWvVYRg1rkDdc/eJkTBa6zzuhXyiQHY7qca4R9gq55KRanPpsXI5nymfopjTX15YhmUPoYRlBtHci8nHc8iMai/lxKvRHYqjQjBAMA4GA1UdDwEB/wQEAwIBhjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBSATNbrdP9JNqPV2Py1PsVq8JQdjDAKBggqhkjOPQQDAwNpADBmAjEA6ED/g94D9J+uHXqnLrmvT/aDHQ4thQEd0dlq7A/Cr8deVl5c1RxYIigL9zC2L7F8AjEA8GE8p/SgguMh1YQdc4acLa/KNJvxn7kjNuK8YAOdgLOaVsjh4rsUecrNIdSUtUlD"
    )
    @Volatile private var sslF: javax.net.ssl.SSLSocketFactory? = null
    @Volatile private var sslTried = false
    private fun tmOf(ks: java.security.KeyStore?): javax.net.ssl.X509TrustManager? {
        val f = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm()); f.init(ks)
        return f.trustManagers.firstOrNull { it is javax.net.ssl.X509TrustManager } as? javax.net.ssl.X509TrustManager
    }
    private fun rootStore(): java.security.KeyStore {
        val ks = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType()); ks.load(null, null)
        val cf = java.security.cert.CertificateFactory.getInstance("X.509")
        for (i in ROOTS.indices) try {
            val der = Base64.decode(ROOTS[i], Base64.DEFAULT)
            ks.setCertificateEntry("a2r_root_" + i, cf.generateCertificate(java.io.ByteArrayInputStream(der)))
        } catch (x: Throwable) {}
        return ks
    }
    private fun sslFactory(): javax.net.ssl.SSLSocketFactory? {
        if (sslTried) return sslF
        synchronized(this) {
            if (sslTried) return sslF
            try {
                val sys = tmOf(null)
                val extra = tmOf(rootStore())
                if (sys != null && extra != null) {
                    val both = object : javax.net.ssl.X509TrustManager {
                        override fun checkClientTrusted(ch: Array<java.security.cert.X509Certificate>, t: String) = sys.checkClientTrusted(ch, t)
                        override fun checkServerTrusted(ch: Array<java.security.cert.X509Certificate>, t: String) {
                            try { sys.checkServerTrusted(ch, t) } catch (e: java.security.cert.CertificateException) {
                                try { extra.checkServerTrusted(ch, t) } catch (x: Throwable) { throw e }
                            }
                        }
                        override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = sys.acceptedIssuers + extra.acceptedIssuers
                    }
                    val ctx = javax.net.ssl.SSLContext.getInstance("TLS"); ctx.init(null, arrayOf<javax.net.ssl.TrustManager>(both), null)
                    sslF = ctx.socketFactory
                }
            } catch (t: Throwable) { sslF = null }
            sslTried = true
        }
        return sslF
    }

    /** آخر سبب فشل باين للمستخدم بدل الفشل في صمت */
    @Volatile var lastErr: String? = null
    private fun errAr(t: Throwable?): String {
        val m = (t?.message ?: "") + " " + (t?.javaClass?.simpleName ?: "")
        return when {
            m.contains("Trust anchor", true) || m.contains("Certificate", true) || m.contains("SSL", true) ->
                "شهادة GitHub مش مقبولة على أندرويد القديم ده"
            m.contains("UnknownHost", true) || m.contains("Unable to resolve", true) -> "مفيش نت أو الشبكة مش واصلة لـ GitHub"
            m.contains("timeout", true) || m.contains("SocketTimeout", true) -> "النت بطيء أو GitHub مردّش في الوقت"
            m.contains("HTTP ") -> "GitHub رد بـ " + m.substringAfter("HTTP ").take(3)
            m.contains("no_downloads") -> "مش قادر أكتب في فولدر التنزيلات"
            m.contains("apk") -> "الملف اللي نزل مش تحديث سليم لنفس التطبيق (حزمة/توقيع/نسخة)"
            m.contains("size") -> "التنزيل مكملش (الحجم ناقص)"
            m.contains("ENOSPC", true) || m.contains("No space", true) -> "المساحة مش مكفية"
            else -> "سبب تقني: " + m.trim().take(90)
        }
    }

    private fun open(url: String): HttpURLConnection {
        val c = URL(url).openConnection() as HttpURLConnection
        if (c is javax.net.ssl.HttpsURLConnection) { val f = sslFactory(); if (f != null) c.sslSocketFactory = f }
        c.connectTimeout = 15000; c.readTimeout = 20000
        c.setRequestProperty("User-Agent", "A2R-Link-Updater")
        return c
    }

    private fun readAll(i: InputStream): String {
        val bo = ByteArrayOutputStream(); val b = ByteArray(8192)
        var total = 0
        i.use { s -> while (true) { val r = s.read(b); if (r <= 0) break; bo.write(b, 0, r); total += r; if (total > 2 * 1024 * 1024) break } }
        return String(bo.toByteArray(), Charsets.UTF_8)
    }

    /** true لو عرف آخر نسخة (حتى لو مفيش APK) */
    private fun fetchLatest(): Boolean {
        tag = null; apkUrl = null; pageUrl = null; apkSize = -1
        var c: HttpURLConnection? = null
        try {
            c = open(API)
            c.setRequestProperty("Accept", "application/vnd.github+json")
            if (c.responseCode == 200) {
                val o = JSONObject(readAll(c.inputStream))
                if (o.optBoolean("draft") || o.optBoolean("prerelease")) return false
                tag = o.optString("tag_name", "").ifEmpty { null }
                pageUrl = o.optString("html_url", WEB)
                val asArr = o.optJSONArray("assets")
                if (asArr != null) for (i in 0 until asArr.length()) {
                    val a = asArr.optJSONObject(i) ?: continue
                    val n = a.optString("name", "")
                    if (n.lowercase(Locale.ROOT).endsWith(".apk")) {
                        apkUrl = a.optString("browser_download_url", "").ifEmpty { null }
                        apkSize = a.optLong("size", -1)
                        if (n == APK_NAME) break
                    }
                }
                if (tag != null) lastErr = null
                return tag != null
            }
            lastErr = "GitHub رد بـ " + c.responseCode
        } catch (t: Throwable) { lastErr = errAr(t)
        } finally { try { c?.disconnect() } catch (t: Throwable) {} }
        // احتياطي: صفحة releases/latest بتحوّل على /releases/tag/vX
        try {
            c = open(WEB)
            c.instanceFollowRedirects = false
            val code = c.responseCode
            val loc = c.getHeaderField("Location")
            if (code in 300..399 && loc != null) {
                val k = loc.indexOf("/releases/tag/")
                if (k >= 0) {
                    val t = Uri.decode(loc.substring(k + 14))
                    tag = t; pageUrl = loc
                    apkUrl = "https://github.com/$OWNER/$REPO/releases/download/" + Uri.encode(t) + "/" + APK_NAME
                    lastErr = null
                    return true
                }
            }
        } catch (t: Throwable) { if (lastErr == null) lastErr = errAr(t)
        } finally { try { c?.disconnect() } catch (t: Throwable) {} }
        return false
    }


    // ---------------- updresume: حالة التنزيل المحفوظة في التنزيلات ----------------
    private fun finalName(t: String) = "A2R-Link-" + t.replace(Regex("[^A-Za-z0-9._-]"), "") + ".apk"
    private fun partName(t: String) = finalName(t) + ".part"
    fun pct(): Int = if (svTotal > 0) ((svGot * 100) / svTotal).toInt().coerceIn(0, 100) else 0
    fun buttonLabel(): String = when {
        kind == 2 && svTag == tag -> "تثبيت"
        kind == 1 && svTag == tag -> "استكمال التحميل " + pct() + "%"
        else -> "دوّر على تحديث"
    }
    private fun canWriteDl(): Boolean = Build.VERSION.SDK_INT >= 29 || Perm.has(act, Manifest.permission.WRITE_EXTERNAL_STORAGE)
    private fun saveState() {
        val e = Cfg.p.edit()
        if (svTag.isEmpty()) { for (k in arrayOf("upd_tag", "upd_url", "upd_total", "upd_got", "upd_uri", "upd_path", "upd_name", "upd_etag", "upd_done")) e.remove(k) }
        else e.putString("upd_tag", svTag).putString("upd_url", svUrl).putLong("upd_total", svTotal).putLong("upd_got", svGot)
            .putString("upd_uri", svUri).putString("upd_path", svPath).putString("upd_name", svName)
            .putString("upd_etag", svEtag).putBoolean("upd_done", svDone)
        e.commit()
    }
    private fun loadState() {
        if (svTag.isNotEmpty()) return
        svTag = Cfg.p.getString("upd_tag", "") ?: ""; if (svTag.isEmpty()) return
        svUrl = Cfg.p.getString("upd_url", "") ?: ""; svTotal = Cfg.p.getLong("upd_total", 0L); svGot = Cfg.p.getLong("upd_got", 0L)
        svUri = Cfg.p.getString("upd_uri", "") ?: ""; svPath = Cfg.p.getString("upd_path", "") ?: ""
        svName = Cfg.p.getString("upd_name", "") ?: partName(svTag); svEtag = Cfg.p.getString("upd_etag", "") ?: ""
        svDone = Cfg.p.getBoolean("upd_done", false)
    }
    private fun targetSize(): Long = try {
        when {
            svUri.isNotEmpty() -> act.contentResolver.openFileDescriptor(Uri.parse(svUri), "r")?.use { it.statSize } ?: -1L
            svPath.isNotEmpty() -> { val f = File(svPath); if (f.isFile) f.length() else -1L }
            else -> -1L
        }
    } catch (x: Throwable) { -1L }
    private fun deleteSaved() {
        loadState()
        try { if (svUri.isNotEmpty()) act.contentResolver.delete(Uri.parse(svUri), null, null) } catch (x: Throwable) {}
        try { if (svPath.isNotEmpty()) File(svPath).delete() } catch (x: Throwable) {}
        svTag = ""; svUrl = ""; svTotal = 0; svGot = 0; svUri = ""; svPath = ""; svName = ""; svEtag = ""; svDone = false
        kind = 0; readyFile = null; saveState()
    }
    private fun createTarget(): Boolean { return try {
        if (Build.VERSION.SDK_INT >= 29) {
            val v = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, svName); put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream")
                put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS); put(MediaStore.MediaColumns.IS_PENDING, 0)
            }
            val u = act.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v) ?: return false
            svUri = u.toString(); svPath = ""
            try { act.contentResolver.query(u, arrayOf(MediaStore.MediaColumns.DISPLAY_NAME), null, null, null)?.use { q -> if (q.moveToFirst()) svName = q.getString(0) ?: svName } } catch (x: Throwable) {}
        } else {
            val d = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS); d.mkdirs()
            var f = File(d, svName); var k = 1
            while (f.exists() && k < 100) { f = File(d, partName(svTag).removeSuffix(".apk.part") + " (" + k + ").apk.part"); k++ }
            if (!f.createNewFile() && !f.isFile) return false
            svPath = f.absolutePath; svUri = ""; svName = f.name
        }
        saveState(); true
    } catch (x: Throwable) { false } }
    private fun openAppend(off: Long): OutputStream {
        if (svUri.isNotEmpty()) {
            val pfd = act.contentResolver.openFileDescriptor(Uri.parse(svUri), "rw") ?: throw java.io.IOException("no_fd")
            val fos = FileOutputStream(pfd.fileDescriptor)
            try { val ch = fos.channel; if (ch.size() > off) ch.truncate(off); ch.position(off) }
            catch (t: Throwable) { try { fos.close(); pfd.close() } catch (x: Throwable) {}; throw t }
            return object : OutputStream() {
                override fun write(b: Int) { fos.write(b) }
                override fun write(b: ByteArray, o: Int, l: Int) { fos.write(b, o, l) }
                override fun flush() { fos.flush() }
                override fun close() { try { fos.close() } finally { try { pfd.close() } catch (x: Throwable) {} } }
            }
        }
        val raf = RandomAccessFile(File(svPath), "rw")
        try { raf.setLength(off); raf.seek(off) } catch (t: Throwable) { raf.close(); throw t }
        return object : OutputStream() {
            override fun write(b: Int) { raf.write(b) }
            override fun write(b: ByteArray, o: Int, l: Int) { raf.write(b, o, l) }
            override fun close() { raf.close() }
        }
    }
    private fun finishName() {
        val want = finalName(svTag)
        try {
            if (svUri.isNotEmpty()) {
                val v = ContentValues().apply { put(MediaStore.MediaColumns.DISPLAY_NAME, want); put(MediaStore.MediaColumns.MIME_TYPE, MIME); put(MediaStore.MediaColumns.IS_PENDING, 0) }
                if (act.contentResolver.update(Uri.parse(svUri), v, null, null) > 0) svName = want
                try { act.contentResolver.query(Uri.parse(svUri), arrayOf(MediaStore.MediaColumns.DISPLAY_NAME), null, null, null)?.use { q -> if (q.moveToFirst()) svName = q.getString(0) ?: svName } } catch (x: Throwable) {}
            } else if (svPath.isNotEmpty()) {
                val f = File(svPath); var dst = File(f.parentFile, want); var k = 1
                while (dst.exists() && dst.absolutePath != f.absolutePath && k < 100) { dst = File(f.parentFile, finalName(svTag).removeSuffix(".apk") + " (" + k + ").apk"); k++ }
                if (f.absolutePath != dst.absolutePath && f.renameTo(dst)) { svPath = dst.absolutePath; svName = dst.name }
                try { android.media.MediaScannerConnection.scanFile(act, arrayOf(svPath), arrayOf(MIME), null) } catch (x: Throwable) {}
            }
        } catch (x: Throwable) {}
        svDone = true; saveState()
    }
    private fun cacheCopy(): File? = try {
        if (svPath.isNotEmpty()) { val f = File(svPath); if (f.isFile) f else null }
        else {
            val out = File(dlDir(), finalName(svTag))
            val inp = act.contentResolver.openInputStream(Uri.parse(svUri)) ?: return null
            inp.use { i -> FileOutputStream(out).use { o -> i.copyTo(o, 1 shl 16) } }
            out
        }
    } catch (x: Throwable) { null }
    /** عند الرجوع: كامل متفحص (2) / ناقص (1) / مفيش (0). في الخلفية بس */
    private fun restore(): Int {
        loadState()
        if (svTag.isEmpty()) { kind = 0; return 0 }
        if (!UpdVer.newer(svTag, curName(), curCode())) { deleteSaved(); return 0 }
        var size = targetSize()
        if (size < 0) {
            if (Build.VERSION.SDK_INT in 23..28 && !canWriteDl()) { kind = 1; return 1 }
            deleteSaved(); return 0
        }
        if (svTotal > 0 && size > svTotal) { deleteSaved(); return 0 }
        svGot = size
        if (svDone || (svTotal > 0 && size == svTotal)) {
            if (!svDone) finishName()
            val f = cacheCopy()
            if (f != null && validApk(f)) { readyFile = f; kind = 2; saveState(); return 2 }
            deleteSaved(); return 0
        }
        kind = 1; saveState(); return 1
    }
    fun onPerm() {
        if (!pendingDl) return
        pendingDl = false
        if (canWriteDl()) download() else toast("لازم تسمح بالتخزين علشان التحديث يتحفظ في التنزيلات ويكمل بعدين")
    }

    // ---------------- الفحص ----------------
    /** manual = من زرار «دوّر على تحديث» في الإعدادات */
    fun check(manual: Boolean) {
        if (busy || downloading) { if (manual) toast("بيدوّر على تحديث…"); return }
        if (manual) dismissedTag = null // «دوّر على تحديث» بيظهر الشريط من جديد
        busy = true
        if (manual) toast("بيدوّر على تحديث…")
        Thread({
            // اللي نزل قبل كده الأول (حتى لو مفيش نت) — قبل سؤال GitHub، زي Contacts
            val rst = restore()
            if (rst != 0) {
                tag = svTag; apkUrl = svUrl; apkSize = svTotal
                publishBanner()
            }
            var ok = false; var nw = false
            if (online()) {
                lastCheck = System.currentTimeMillis()
                ok = fetchLatest()
                nw = ok && apkUrl != null && UpdVer.newer(tag, curName(), curCode())
            }
            act.runOnUiThread {
                busy = false
                if (act.isFinishing) return@runOnUiThread
                when {
                    // أحدث من اللي نازلة = هي اللي بتتعرض في الشريط (القديمة
                    // بتتمسح وقت ما تنزيل الجديدة يبدأ، زي Contacts)
                    nw -> {
                        bannerError = null; publishBanner()
                        if (manual) toast("في تحديث " + vTag(tag ?: "") + " — هتلاقيه في الشاشة الرئيسية")
                    }
                    rst != 0 -> {
                        tag = svTag; apkUrl = svUrl; apkSize = svTotal
                        publishBanner()
                        if (manual) toast("التحديث " + vTag(svTag) + " موجود في الشاشة الرئيسية")
                    }
                    manual && !ok -> msg("مقدرتش أوصل لـ GitHub دلوقتي" + (lastErr?.let { " — $it" } ?: "") + ". جرّب تاني بعدين، أو نزّل التحديث من المتصفح:\n$WEB")
                    manual -> msg("إنت على آخر نسخة v" + curName())
                    ok -> publishBanner() // اتثبّت خلاص: الشريط بيختفي
                }
            }
        }, "a2r-upd").start()
    }

    /** أول ما التطبيق يفتح */
    fun onOpen() { if (lastCheck == 0L) check(false) }

    /** من onResume: كل ~6 ساعات وهو مفتوح + نكمل التثبيت بعد إذن «مصادر غير معروفة» */
    fun onResume() {
        val f = pendingInstall
        if (f != null) {
            pendingInstall = null
            if (Build.VERSION.SDK_INT < 26 || act.packageManager.canRequestPackageInstalls()) install(f)
            else toast("لازم تسمح بتثبيت التحديث من الإعدادات علشان يتحدّث")
            return
        }
        if (lastCheck > 0 && System.currentTimeMillis() - lastCheck > EVERY) check(false)
    }

    private fun vTag(t: String) = if (t.startsWith("v")) t else "v$t"

    private fun msg(m: String) {
        try { android.app.AlertDialog.Builder(act).setMessage(m).setPositiveButton("تمام", null).show() } catch (x: Throwable) { toast(m) }
    }

    private fun toast(t: String) { try { Toast.makeText(act, t, Toast.LENGTH_SHORT).show() } catch (x: Throwable) {} }

    // ---------------- التنزيل والتثبيت ----------------
    /** أندرويد أقل من 7: ملف عادي في الكاش الخارجي (شاشة التثبيت تقدر تقراه). 7+: كاش التطبيق + UpdFiles (content://) */
    private fun dlDir(): File {
        var d: File? = null
        if (Build.VERSION.SDK_INT < 24) d = act.externalCacheDir
        if (d == null) d = act.cacheDir
        val u = File(d, "upd"); u.mkdirs(); return u
    }

    private fun cleanOld() {
        try { for (d in listOf(act.externalCacheDir, act.cacheDir)) { if (d == null) continue; File(d, "upd").listFiles()?.forEach { it.delete() } } } catch (x: Throwable) {}
    }

    @Suppress("DEPRECATION")
    private fun download() {
        val url = apkUrl ?: return
        val tg = tag ?: return
        if (Build.VERSION.SDK_INT in 23..28 && !canWriteDl()) {
            pendingDl = true
            try { act.requestPermissions(arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE), 12) } catch (x: Throwable) { pendingDl = false }
            return
        }
        cancelDl = false
        // التقدم والإلغاء في الشريط نفسه زي Contacts (مش ديالوج)
        downloading = true; bannerError = null; publishBanner()
        Thread({
            var err: String? = null; var out: File? = null
            try {
                loadState()
                if (svTag == tg && svDone && restore() == 2) out = readyFile
                if (out == null) {
                    if (svTag != tg) {
                        if (svTag.isNotEmpty()) deleteSaved()
                        svTag = tg; svUrl = url; svTotal = if (apkSize > 0) apkSize else 0L; svGot = 0
                        svUri = ""; svPath = ""; svName = partName(tg); svEtag = ""; svDone = false
                        if (!createTarget()) throw java.io.IOException("no_downloads")
                    }
                    svUrl = url; if (apkSize > 0) svTotal = apkSize
                    var off = targetSize().coerceAtLeast(0L)
                    if (svTotal > 0 && off > svTotal) off = 0L
                    svGot = off; kind = 1; saveState()
                    var restarted = false
                    while (true) {
                        var u = url; var hops = 0; var c: HttpURLConnection? = null
                        try {
                            while (true) {
                                c = open(u); c.instanceFollowRedirects = false; c.readTimeout = 30000
                                if (off > 0) { c.setRequestProperty("Range", "bytes=" + off + "-"); if (svEtag.isNotEmpty()) c.setRequestProperty("If-Range", svEtag) }
                                val code = c.responseCode
                                if (code in 301..308 && hops < 6) {
                                    val loc = c.getHeaderField("Location"); c.disconnect()
                                    if (loc == null || !loc.startsWith("https://")) throw java.io.IOException("redirect")
                                    u = loc; hops++; continue
                                }
                                break
                            }
                            val conn = c ?: throw java.io.IOException("conn")
                            val code = conn.responseCode
                            if (code == 416 && off > 0) {
                                if (svTotal > 0 && off == svTotal) { svGot = off; break }
                                if (!restarted) { restarted = true; off = 0L; continue }
                                throw java.io.IOException("http416")
                            }
                            if (code != 200 && code != 206) throw java.io.IOException("HTTP $code")
                            if (code == 206) {
                                val m = Regex("bytes (\\d+)-(\\d+)/(\\d+|\\*)").find(conn.getHeaderField("Content-Range") ?: "")
                                val startAt = m?.groupValues?.get(1)?.toLongOrNull() ?: -1L
                                if (startAt != off) {
                                    if (!restarted && off > 0) { restarted = true; off = 0L; continue }
                                    throw java.io.IOException("range")
                                }
                                val tot = m?.groupValues?.get(3)?.toLongOrNull() ?: 0L
                                if (tot > 0) svTotal = tot
                            } else off = 0L
                            conn.getHeaderField("ETag")?.let { svEtag = it }
                            if (svTotal <= 0) { val len = conn.contentLength.toLong(); if (len > 0) svTotal = off + len }
                            saveState()
                            var got = off; var savedAt = got; var lastP = -1
                            conn.inputStream.use { ins -> openAppend(off).use { os ->
                                val b = ByteArray(32768)
                                while (true) {
                                    val r = ins.read(b); if (r <= 0) break
                                    if (cancelDl) { svGot = got; saveState(); throw InterruptedException() }
                                    os.write(b, 0, r); got += r; svGot = got
                                    if (svTotal > 0) {
                                        val pp = pct()
                                        if (pp != lastP) { lastP = pp; publishBanner() }
                                    }
                                    if (got - savedAt >= (1 shl 20)) { savedAt = got; saveState() }
                                }
                            } }
                            svGot = got; saveState()
                            if (svTotal > 0 && got != svTotal) throw java.io.IOException("size")
                            if (svTotal <= 0) svTotal = got
                            break
                        } finally { try { c?.disconnect() } catch (x: Throwable) {} }
                    }
                    finishName()
                    val f = cacheCopy() ?: throw java.io.IOException("copy")
                    if (!validApk(f)) { deleteSaved(); throw java.io.IOException("apk") }
                    readyFile = f; kind = 2; saveState(); out = f
                }
            } catch (ie: InterruptedException) { err = "cancel"
            } catch (t: Throwable) { err = t.toString(); lastErr = errAr(t) }
            val e = err; val done = out
            downloading = false
            act.runOnUiThread {
                if (e == null && done != null) {
                    // كامل ومتفحص: الشريط «اتنزل» + «تثبيت» وبيفتح التثبيت؛
                    // لو ما اتثبّتش الشريط بيفضل لحد ما يتثبّت فعلاً
                    bannerError = null; publishBanner(); install(done)
                    return@runOnUiThread
                }
                if (svTag == tg && svGot > 0 && !svDone) {
                    kind = 1
                    bannerError = if (e == "cancel") null
                        else "التنزيل وقف عند " + pct() + "%" + (lastErr?.let { " — $it" } ?: "") + " — دوس «استكمال التحميل» وهنكمّل من مكان ما وقف."
                    publishBanner()
                    return@runOnUiThread
                }
                if (e == "cancel") { publishBanner(); return@runOnUiThread }
                bannerError = "مش قادر ينزل التحديث" + (lastErr?.let { " — $it" } ?: "") + ". دوس «حاول تاني» أو «فتح في المتصفح»."
                publishBanner()
            }
        }, "a2r-upd-dl").start()
    }

    /** الملف APK سليم ولنفس التطبيق ونسخته أحدث؟ */
    @Suppress("DEPRECATION")
    private fun validApk(f: File): Boolean = try {
        if (f.length() < 100 * 1024) false
        else {
            val flags = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_SIGNATURES else PackageManager.GET_SIGNATURES
            val pi = act.packageManager.getPackageArchiveInfo(f.absolutePath, flags)
            val code = if (pi == null) 0L else if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode else pi.versionCode.toLong()
            if (pi == null || act.packageName != pi.packageName || code <= curCode()) false
            else {
                fun certs(p: android.content.pm.PackageInfo?): Set<String> {
                    if (p == null) return emptySet()
                    var arr: Array<android.content.pm.Signature>? = null
                    if (Build.VERSION.SDK_INT >= 28) try {
                        val si = p.signingInfo
                        if (si != null) arr = if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory
                    } catch (x: Throwable) {}
                    if (arr == null || arr.isEmpty()) @Suppress("DEPRECATION") { arr = p.signatures }
                    val out = HashSet<String>()
                    if (arr != null) for (sg in arr) try {
                        out.add(java.security.MessageDigest.getInstance("SHA-256").digest(sg.toByteArray())
                            .joinToString("") { String.format(Locale.ROOT, "%02x", it) })
                    } catch (x: Throwable) {}
                    return out
                }
                val a = certs(pi); val b = certs(try { act.packageManager.getPackageInfo(act.packageName, flags) } catch (x: Throwable) { null })
                a.isEmpty() || b.isEmpty() || a.any { b.contains(it) }
            }
        }
    } catch (t: Throwable) { false }

    private fun install(f: File) {
        try {
            if (!f.exists()) { toast("ملف التحديث مش موجود — جرّب تاني"); return }
            if (Build.VERSION.SDK_INT >= 26 && !act.packageManager.canRequestPackageInstalls()) {
                pendingInstall = f
                bannerError = "اسمح للتطبيق إنه يسطّب من الشاشة اللي هتفتح، وبعدين دوس «تثبيت» تاني."
                publishBanner()
                act.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + act.packageName)))
                return
            }
            val i = Intent(Intent.ACTION_VIEW)
            val u: Uri
            if (Build.VERSION.SDK_INT >= 24) {
                u = UpdFiles.uriFor(f)
                i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            } else {
                try { f.setReadable(true, false); f.parentFile?.setExecutable(true, false); f.parentFile?.setReadable(true, false) } catch (x: Throwable) {}
                u = Uri.fromFile(f)
            }
            i.setDataAndType(u, MIME)
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            act.startActivity(i)
        } catch (t: Throwable) {
            bannerError = "التحديث اتنزل، بس التسطيب محتاج تسمح للتطبيق إنه يسطّب. دوس «تثبيت» تاني ووافق."
            publishBanner()
        }
    }

    private fun openBrowser(url: String) {
        try { act.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
        catch (t: Throwable) {
            try { act.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(pageUrl ?: WEB)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
            catch (t2: Throwable) { msg("افتح اللينك ده من المتصفح ونزّل التحديث:\n$WEB") }
        }
    }
}

class MainActivity : Activity() {
    private val GOLD = 0xFFE6B24A.toInt(); private val BG = 0xFF0E1015.toInt(); private val SURF = 0xFF181B22.toInt()
    private val SURF2 = 0xFF20242D.toInt(); private val MUTED = 0xFFBFC5D0.toInt(); private val OK = 0xFF4CD08A.toInt(); private val BAD = 0xFFFF6B6B.toInt()
    private lateinit var root: LinearLayout
    private var nameEdit: EditText? = null
    private var summaryBox: LinearLayout? = null
    private var page = 0 // 1.6: 0 = الشاشة الرئيسية، 1 = الإعدادات (بعد كلمة السر)
    private var speedAsking = false
    private var forceSpeedAsk = false
    private var upd: Upd? = null // تحديث التطبيق من GitHub

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        CrashLog.install(this)
        Cfg.init(this)
        window.statusBarColor = BG
        LinkService.start(this)
        Xfer.init(this)
        sv = ScrollView(this); sv.setBackgroundColor(BG)
        root = LinearLayout(this); root.orientation = LinearLayout.VERTICAL
        root.layoutDirection = View.LAYOUT_DIRECTION_RTL
        root.setPadding(dp(14), dp(14), dp(14), dp(24))
        sv.addView(root)
        frame = android.widget.FrameLayout(this); frame.setBackgroundColor(BG)
        frame.addView(sv, android.widget.FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        setContentView(frame)
        if (intent?.action == "speed_ask" || intent?.hasExtra("speed_ask") == true) forceSpeedAsk = true
        handleXferIntent(intent)
        // تحديث: بيدوّر بهدوء مرة لما التطبيق يفتح، والسؤال بيظهر في الشاشة الرئيسية بس
        upd = Upd(this).also { u ->
            u.canAsk = { page == 0 && !isFinishing }
            u.onBannerChanged = { refreshUpdBanner() }
            u.onOpen()
        }
    }

    override fun onNewIntent(i: Intent?) {
        super.onNewIntent(i)
        if (i?.action == "speed_ask" || i?.hasExtra("speed_ask") == true) forceSpeedAsk = true
        handleXferIntent(i)
    }

    /** إذن الـVPN المحلي: النظام بيسأل أول تفعيل بس. الطلب المحفوظ من Home بيتسأل عنه أول ما Link يبقى في الواجهة */
    private fun maybeAskSpeed(force: Boolean) {
        if (!Speed.on || speedAsking || isFinishing) return
        val prep = Speed.prepare(this)
        if (prep == null) { if (!Speed.running) Speed.kick(this); return }
        if (!force && Speed.at <= Cfg.p.getLong("sl_asked_at", 0L)) return
        Cfg.p.edit().putLong("sl_asked_at", Speed.at).apply()
        speedAsking = true
        try { startActivityForResult(prep, 80) } catch (e: Exception) {
            speedAsking = false
            toast("الموبايل رفض يفتح إذن الـVPN — جرّب من إعدادات Link")
        }
    }

    private fun handleXferIntent(i: Intent?) {
        i ?: return
        val id = i.getStringExtra("offer") ?: return
        when (i.action) {
            "xfer_accept", "x2_accept" -> { Xfer.recv.decide(id, true); Xfer.kick(); toast("اتقبل ✓ — النقل بدأ"); viewIn = id; viewJob = null; page = 4 }
            "xfer_reject", "x2_reject" -> { Xfer.recv.decide(id, false); Xfer.kick(); toast("اترفض") }
            "x2_ask" -> { if (page != 1) page = 5 }
            "pf_ask" -> { if (page != 1) page = 5 }
            "x2_view" -> { if (Xfer.job(id) != null) { viewJob = id; viewIn = null } else { viewIn = id; viewJob = null }; if (page != 1) page = 4 }
            "x2_history" -> { if (page != 1) page = 6 }
        }
        i.action = ""
        i.removeExtra("offer")
        build()
    }

    override fun onResume() {
        super.onResume(); resumed = true; Ui.hook = { onUiChanged() }; Ui.tickHook = { onUiChanged() }
        Xfer.init(this); Xfer.fgSync(); Xfer.progressNotif(this)   // الرجوع للتطبيق يعرض التقدم الحي على طول
        // 1.6: الإعدادات بتتقفل لوحدها لو التطبيق فضل برّه أكتر من 3 دقايق
        if (page == 1 && System.currentTimeMillis() - Prot.lastUnlock > 3 * 60_000L) { page = 0; Prot.lock() }
        build()
        val force = forceSpeedAsk; forceSpeedAsk = false
        maybeAskSpeed(force)
        upd?.onResume()
    }

    @Deprecated("Activity.onBackPressed")
    override fun onBackPressed() {
        if (page == 1) { page = 0; Prot.lock(); build(); return }
        // 1.7: شاشات النقل — الرجوع خطوة لورا
        when (page) {
            2 -> { sel.clear(); preferPeer = null; page = 0; build(); return }
            3 -> { page = 2; build(); return }
            4, 5, 6, 7 -> { page = 0; build(); return }
        }
        @Suppress("DEPRECATION") super.onBackPressed()
    }
    override fun onPause() { super.onPause(); resumed = false; Ui.hook = null; Ui.tickHook = null }

    private fun tv(t: String, size: Float = 14f, color: Int = Color.WHITE, bold: Boolean = false, center: Boolean = false): TextView =
        TextView(this).apply {
            text = t; textSize = size; setTextColor(color)
            if (bold) typeface = Typeface.DEFAULT_BOLD
            gravity = if (center) Gravity.CENTER else Gravity.START
            textDirection = View.TEXT_DIRECTION_RTL
            setLineSpacing(0f, 1.15f)
        }

    private fun card(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = GradientDrawable().apply { setColor(SURF); cornerRadius = dp(18).toFloat(); setStroke(1, 0x1FFFFFFF) }
        setPadding(dp(14), dp(12), dp(14), dp(12))
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10) }
    }

    private fun btn(t: String, filled: Boolean = false, on: () -> Unit): Button = Button(this).apply {
        text = t; isAllCaps = false; textSize = 14f
        setTextColor(if (filled) 0xFF1A1405.toInt() else 0xFFF2D28C.toInt())
        background = GradientDrawable().apply { setColor(if (filled) GOLD else SURF2); cornerRadius = dp(14).toFloat(); if (!filled) setStroke(dp(1), 0x8CE6B24A.toInt()) }
        setPadding(dp(12), dp(8), dp(12), dp(8))
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(6) }
        setOnClickListener { on() }
    }

    private fun open(i: Intent) { try { startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } catch (e: Exception) { try { startActivity(Intent(Settings.ACTION_SETTINGS)) } catch (x: Exception) {} } }

    private fun openRunChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        try { LinkService.ensureChannel(this) } catch (e: Exception) {}
        try {
            startActivity(Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                .putExtra(Settings.EXTRA_CHANNEL_ID, LinkService.RUN_CH)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (e: Exception) {
            try {
                startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } catch (x: Exception) { open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))) }
        }
    }

    private fun permRow(box: LinearLayout, ok: Boolean, title: String, why: String, action: String?, onTap: (() -> Unit)?) {
        val row = LinearLayout(this); row.orientation = LinearLayout.VERTICAL
        row.setPadding(0, dp(6), 0, dp(6))
        row.addView(tv((if (ok) "✓  " else "✗  ") + title, 15f, if (ok) OK else BAD, true))
        row.addView(tv(why, 12.5f, MUTED))
        if (!ok && action != null && onTap != null) row.addView(permBtn(action, onTap))
        box.addView(row)
    }

    // 1.5.2: الكارت بتاع كود الربط يظهر في الشاشة بس لحد أول ربط مع A2R Home — بعد كده من ⋮
    private fun showLinkCard(): Boolean = Cfg.tokens().length() == 0


    private var updTitleView: TextView? = null
    private var updBarView: android.widget.ProgressBar? = null
    private var updSizeView: TextView? = null

    /** أثناء التنزيل بنحدّث الشريط مكانه (من غير إعادة بناء الشاشة كلها) */
    private fun refreshUpdBanner() {
        if (page != 0 || isFinishing) return
        val u = upd ?: return
        val t = updTitleView
        if (u.downloading && t != null && t.isAttachedToWindow) {
            t.text = u.bannerTitle()
            updBarView?.progress = u.pct()
            updSizeView?.text = u.bannerSizeLine()
            return
        }
        build()
    }

    private fun updBtn(t: String, filled: Boolean, on: () -> Unit): Button = Button(this).apply {
        text = t; isAllCaps = false; textSize = 13f
        setTextColor(if (filled) 0xFF1A1405.toInt() else GOLD)
        background = GradientDrawable().apply {
            setColor(if (filled) GOLD else 0x00000000); cornerRadius = dp(10).toFloat()
        }
        setPadding(dp(14), dp(6), dp(14), dp(6))
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        setOnClickListener { on() }
    }

    /** شريط التحديث زي Contacts: كامل «اتنزل»+«تثبيت»، ناقص «نزل منه X%»+
     *  «استكمال التحميل X%»، جديد «فيه نسخة جديدة»+«تحديث»، و✕ للجلسة بس. */
    private fun updBannerView(): View? {
        val u = upd ?: return null
        updTitleView = null; updBarView = null; updSizeView = null
        if (!u.bannerVisible) return null
        val box = LinearLayout(this); box.orientation = LinearLayout.VERTICAL
        box.layoutDirection = View.LAYOUT_DIRECTION_RTL
        box.background = GradientDrawable().apply {
            setColor(0x29E6B24A); cornerRadius = dp(12).toFloat()
        }
        box.setPadding(dp(14), dp(8), dp(8), dp(8))
        box.layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(10) }
        val row = LinearLayout(this); row.orientation = LinearLayout.HORIZONTAL
        row.gravity = Gravity.CENTER_VERTICAL
        val icon = tv(if (u.downloading) "⬇" else if (u.bannerSame && u.kind == 2) "✓" else "↻", 15f, GOLD, true)
        val title = tv(u.bannerTitle(), 12.5f, GOLD, true)
        title.layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        updTitleView = title
        val close = TextView(this).apply {
            text = "✕"; textSize = 15f; gravity = Gravity.CENTER
            setTextColor(if (u.downloading) MUTED else GOLD)
            setPadding(dp(6), dp(4), dp(6), dp(4))
            // أثناء التنزيل ✕ مقفول (زي Contacts) — الإلغاء من زرار «إلغاء»
            if (!u.downloading) setOnClickListener { u.dismissBanner() }
        }
        row.addView(icon); row.addView(title); row.addView(close)
        box.addView(row)
        if (u.downloading) {
            val bar = android.widget.ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal)
            bar.max = 100; bar.progress = u.pct()
            bar.layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }
            updBarView = bar
            box.addView(bar)
            val r2 = LinearLayout(this); r2.orientation = LinearLayout.HORIZONTAL
            r2.gravity = Gravity.CENTER_VERTICAL
            val size = tv(u.bannerSizeLine(), 11f, MUTED)
            size.layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            updSizeView = size
            r2.addView(size)
            r2.addView(updBtn("إلغاء", false) { u.cancelDownload() })
            box.addView(r2)
        } else {
            val r2 = LinearLayout(this); r2.orientation = LinearLayout.HORIZONTAL
            r2.gravity = Gravity.CENTER_VERTICAL
            r2.layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }
            r2.addView(updBtn(u.bannerButton(), true) { u.bannerAction() })
            // «فتح في المتصفح»: في الناقص دايمًا، وفي الكامل لو في خطأ (زي Contacts)
            val partial = u.bannerSame && u.kind == 1
            if (partial || u.bannerError != null) {
                r2.addView(updBtn("فتح في المتصفح", false) { u.bannerBrowser() })
            }
            box.addView(r2)
            u.bannerError?.let { box.addView(tv(it, 11f, MUTED)) }
        }
        return box
    }

    private fun build() {
        live.clear(); radarView = null; nearbyBox = null
        if (page == 2) { showPick(); return }
        pickView?.let { frame.removeView(it); pickView = null }
        sv.visibility = View.VISIBLE
        root.removeAllViews()
        sig = stateSig()
        if (page == 1) { if (Prot.hasPass) { buildSettings(); return } else page = 0 }
        when (page) { 3 -> { buildRadar(); return }; 4 -> { buildTransfer(); return }; 5 -> { buildReceive(); return }; 6 -> { buildHistory(); return }; 7 -> { buildRecvFolder(); return } }
        // العنوان + ⋮
        val top = LinearLayout(this); top.orientation = LinearLayout.HORIZONTAL; top.gravity = Gravity.CENTER_VERTICAL
        val head = LinearLayout(this); head.orientation = LinearLayout.VERTICAL; head.gravity = Gravity.CENTER_HORIZONTAL
        head.layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        head.addView(tv("A2R Link", 26f, GOLD, true, true))
        if (Cfg.named) head.addView(tv(Cfg.name, 17f, Color.WHITE, true, true))
        head.addView(tv("v$VERSION — الجهاز ده بيبعت استهلاكه لـ A2R Home على واي فاي البيت بس", 12.5f, MUTED, center = true))
        val more = TextView(this).apply {
            text = "⋮"; textSize = 26f; setTextColor(GOLD); typeface = Typeface.DEFAULT_BOLD; gravity = Gravity.CENTER
            setPadding(dp(10), dp(4), dp(10), dp(4))
            layoutParams = LinearLayout.LayoutParams(dp(44), dp(48))
            setOnClickListener { v -> showMenu(v) }
        }
        // RTL: أول ابن يمين → العنوان يمين والنقط شمال
        val spacer = View(this); spacer.layoutParams = LinearLayout.LayoutParams(dp(44), 1)
        top.addView(spacer); top.addView(head); top.addView(more)
        root.addView(top)

        // شريط التحديث الثابت في الشاشة الرئيسية (زي A2R Contacts)
        updBannerView()?.let { root.addView(it) }

        // تحديد السرعة: بيظهر بس لو مفعّل/مستني (مقفول افتراضيًا فمفيش كارت)
        if (Speed.on) {
            val sc2 = card()
            sc2.addView(tv(if (Speed.running) "✓ تحديد السرعة شغال" else "⏳ تحديد السرعة مستني التفعيل", 15f, if (Speed.running) OK else GOLD, true))
            sc2.addView(tv(Speed.ratesTxt() + if (Speed.src == "home") " — من A2R Home" else " — يدوي من الإعدادات", 13f, MUTED))
            if (!Speed.running) sc2.addView(btn("فعّل دلوقتي", true) { maybeAskSpeed(true) })
            root.addView(sc2)
        }

        // اسم الجهاز — يظهر أول مرة بس لحد ما يتسمى، بعد كده من ⋮ «تغيير الاسم»
        nameEdit = null
        if (!Cfg.named) {
            val nc = card()
            nc.addView(tv("اسم الجهاز (هيظهر بيه في A2R Home)", 14f, Color.WHITE, true))
            val e = nameField("")
            nameEdit = e
            nc.addView(e)
            nc.addView(btn("حفظ الاسم", true) {
                val v = e.text.toString().trim()
                if (v.isEmpty()) toast("اكتب اسم للجهاز") else { Cfg.name = v; toast("اتحفظ ✓"); build() }
            })
            root.addView(nc)
        }

        // 1.7: نقل الملفات — إرسال/استقبال كبار + أجهزة جنبك + آخر النقل
        homeXfer()

        // الصلاحيات
        val pc = card()
        pc.addView(tv("الصلاحيات (مرة واحدة بس)", 15f, Color.WHITE, true))
        permRow(pc, Perm.usage(this), "الوصول لبيانات الاستخدام",
            "علشان يعرف كل تطبيق استهلك كام ووقت الشاشة. افتح الصفحة واختار A2R Link وفعّل «السماح».",
            "افتح إعدادات بيانات الاستخدام") { open(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) }
        val accHint = StringBuilder("علشان يعرف المواقع اللي اتفتحت في المتصفح (كروم، سامسونج، فايرفوكس…). بيقرا شريط العنوان بس في المتصفحات، ومش بيقرا أي حاجة تانية. ولو A2R Home حظر موقع أو تطبيق على الجهاز ده، هي دي اللي بتقفله.")
        accHint.append("\nافتح «تسهيل الاستخدام» ← «التطبيقات المثبّتة» (أو «الخدمات») ← A2R Link ← شغّل.")
        if (Build.VERSION.SDK_INT >= 33) accHint.append("\nلو الاختيار رمادي ومكتوب «إعداد محظور/مقيّد»: دوس «معلومات التطبيق» تحت ← النقط التلاتة فوق ← «السماح بالإعدادات المقيّدة»، وارجع فعّله.")
        permRow(pc, Perm.access(this), "تسهيل الاستخدام — المواقع", accHint.toString(), "افتح تسهيل الاستخدام") { open(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
        if (Build.VERSION.SDK_INT >= 33 && !Perm.access(this))
            pc.addView(btn("معلومات التطبيق") { open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))) })
        if (Build.VERSION.SDK_INT in 24..28)
            permRow(pc, Usage.mobilePerAppOk(this), "استهلاك الباقة لكل تطبيق (اختياري)",
                "من غيرها هيبان إجمالي الباقة بس. الواي فاي مش محتاجها.", "اسمح") {
                requestPermissions(arrayOf(Manifest.permission.READ_PHONE_STATE), 8)
            }
        if (Build.VERSION.SDK_INT >= 23)
            permRow(pc, Perm.battery(this), "من غير توفير البطارية",
                "علشان الموبايل ميقفلش التطبيق وهو مقفول الشاشة. اختار «كل التطبيقات» ← A2R Link ← «من غير قيود/مش متحسن».",
                "افتح إعدادات البطارية") { open(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
        root.addView(pc)

        // إشعار «A2R Link شغال»
        val ncard = card()
        ncard.addView(tv("إشعار «A2R Link شغال»", 15f, Color.WHITE, true))
        if (Build.VERSION.SDK_INT >= 26) {
            if (Perm.runHidden(this)) {
                ncard.addView(tv("الإشعار مخفي ✓", 15f, OK, true))
                ncard.addView(tv("التطبيق شغال عادي وبيبعت الاستهلاك لـ A2R Home. لو عايز ترجّعه افتح نفس الصفحة وشغّله.", 12.5f, MUTED))
                ncard.addView(btn("إعدادات الإشعار") { openRunChannel() })
            } else {
                ncard.addView(tv("اقفل \"A2R Link شغال\" — التطبيق هيفضل شغال عادي", 12.5f, MUTED))
                ncard.addView(btn("اخفي الإشعار", true) { openRunChannel() })
            }
        } else {
            ncard.addView(tv("الإشعار ده مينفعش يتخفي على إصدار أندرويد ده (أندرويد 7 أو أقدم) — ده شرط علشان التطبيق يفضل شغال.", 12.5f, MUTED))
        }
        root.addView(ncard)

        // 1.4: الحظر اللي A2R Home حاطه على الجهاز ده
        Rules.load()
        val bc = card()
        bc.addView(tv("الحظر من A2R Home", 15f, Color.WHITE, true))
        if (Rules.empty) {
            bc.addView(tv("مفيش مواقع أو تطبيقات محظورة على الجهاز ده — يعني مفيش قواعد حظر واصلة هنا لسه.", 12.5f, MUTED))
            if (!Perm.access(this)) {
                bc.addView(tv("✗ وكمان «تسهيل الاستخدام — المواقع» مقفول: لو اتبعت حظر من A2R Home مش هيشتغل غير لما يتفعّل.", 13f, BAD, true))
                bc.addView(btn("افتح تسهيل الاستخدام") { open(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) })
            }
        } else {
            bc.addView(tv("${Rules.sites.size} موقع • ${Rules.apps.size} تطبيق" + (if (Rules.fbv) " • فيديوهات فيسبوك (تجريبي)" else ""), 14f, GOLD, true))
            if (Rules.sites.isNotEmpty())
                bc.addView(tv("المواقع: " + Rules.sites.take(12).joinToString("، ") + if (Rules.sites.size > 12) " …" else "", 12.5f, MUTED))
            if (Rules.at > 0) bc.addView(tv("آخر تحديث: " + android.text.format.DateFormat.format("dd/MM HH:mm", Rules.at), 12.5f, MUTED))
            val accSeen = Cfg.p.getLong("acc_seen", 0L)
            if (Perm.access(this) && System.currentTimeMillis() - accSeen < 120_000) bc.addView(tv("✓ الحظر شغال على الجهاز ده (في المتصفح ونوافذ المتصفح جوه التطبيقات).", 13f, OK, true))
            else if (Perm.access(this)) bc.addView(tv("⚠ تسهيل الاستخدام مفعّل بس الخدمة مش بترد دلوقتي — اقفله وفعّله تاني من الإعدادات تحت.", 13f, BAD, true))
            else {
                bc.addView(tv("✗ الحظر مش شغال: لازم «تسهيل الاستخدام — المواقع» يبقى مفعّل.", 13f, BAD, true))
                bc.addView(btn("افتح تسهيل الاستخدام", true) { open(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) })
            }
            val lb = try { Cfg.p.getString("last_block", "") ?: "" } catch (x: Exception) { "" }
            val lbAt = lb.substringAfterLast('|', "").toLongOrNull() ?: 0L
            if (lbAt > 0) bc.addView(tv("آخر موقع اتقفل هنا: " + lb.substringBeforeLast('|') + " — " +
                android.text.format.DateFormat.format("dd/MM HH:mm", lbAt), 12.5f, MUTED))
            val ls = try { Cfg.p.getString("last_seen_host", "") ?: "" } catch (x: Exception) { "" }
            val lsAt = ls.substringAfterLast('|', "").toLongOrNull() ?: 0L
            if (lsAt > 0) bc.addView(tv("آخر موقع شافه الحظر في المتصفح: " + ls.substringBeforeLast('|') + " — " +
                android.text.format.DateFormat.format("dd/MM HH:mm", lsAt), 12.5f, MUTED))
        }
        bc.addView(tv("القايمة بتتغير من A2R Home بس. الحظر بيقرا شريط العنوان بس، وبره المتصفحات مفيش تسجيل مواقع.", 12f, MUTED))
        root.addView(bc)

        // الربط — يظهر في الشاشة بس لحد أول ربط مع A2R Home (أو لو الربط كله اتلغى)
        if (showLinkCard()) {
            val lc = card()
            linkContent(lc, null)
            root.addView(lc)
        }

        // ملخص النهارده
        val sc = card()
        sc.addView(tv("النهارده على الجهاز ده", 15f, Color.WHITE, true))
        val box = LinearLayout(this); box.orientation = LinearLayout.VERTICAL
        box.addView(tv("بيحسب…", 13f, MUTED))
        sc.addView(box); summaryBox = box
        root.addView(sc)
        loadSummary()
    }

    private fun nameField(init: String): EditText = EditText(this).apply {
        setText(init); hint = "مثلاً: موبايل ماما"; setHintTextColor(0x80FFFFFF.toInt())
        setTextColor(Color.WHITE); inputType = InputType.TYPE_CLASS_TEXT; textDirection = View.TEXT_DIRECTION_RTL
        background = GradientDrawable().apply { setColor(SURF2); cornerRadius = dp(14).toFloat() }
        setPadding(dp(12), dp(10), dp(12), dp(10))
    }

    // 1.5.2: زرار الإرسال — أكبر ومتدرج، مختلف عن أي زرار تاني
    private fun sendBtn(t: String, on: () -> Unit): Button = Button(this).apply {
        text = t; isAllCaps = false; textSize = 18f; typeface = Typeface.DEFAULT_BOLD
        setTextColor(0xFF1A1405.toInt())
        background = GradientDrawable(GradientDrawable.Orientation.RIGHT_LEFT, intArrayOf(0xFFF5D27A.toInt(), GOLD, 0xFFC98F22.toInt())).apply { cornerRadius = dp(16).toFloat() }
        setPadding(dp(12), dp(16), dp(12), dp(16))
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10); bottomMargin = dp(4) }
        setOnClickListener { on() }
    }

    // 1.5.2: أزرار الصلاحيات — صغيرة بحدود برتقالي، مش شبه زرار الإرسال
    private fun permBtn(t: String, on: () -> Unit): Button = Button(this).apply {
        text = "⚠  $t"; isAllCaps = false; textSize = 12.5f
        setTextColor(0xFFFFB45A.toInt())
        background = GradientDrawable().apply { setColor(0x00000000); cornerRadius = dp(12).toFloat(); setStroke(dp(1), 0x99FFB45A.toInt()) }
        setPadding(dp(10), dp(4), dp(10), dp(4)); minHeight = 0; minimumHeight = 0
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(6) }
        setOnClickListener { on() }
    }

    // 1.6: ⋮ فيها «الإعدادات» بس — الاسم وكود الربط والحماية كلهم جوه الإعدادات بكلمة السر
    private fun showMenu(anchor: View) {
        val pm = android.widget.PopupMenu(this, anchor)
        pm.menu.add(0, 1, 0, "⚙ الإعدادات 🔒")
        pm.setOnMenuItemClickListener { mi ->
            when (mi.itemId) { 1 -> openSettings() }
            true
        }
        pm.show()
    }

    // ---------- 1.6: الإعدادات بكلمة سر ----------
    private fun passField(h: String): EditText = EditText(this).apply {
        hint = h; setHintTextColor(0x80FFFFFF.toInt()); setTextColor(Color.WHITE)
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        textDirection = View.TEXT_DIRECTION_LOCALE
        background = GradientDrawable().apply { setColor(SURF2); cornerRadius = dp(14).toFloat() }
        setPadding(dp(12), dp(10), dp(12), dp(10))
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) }
    }

    private fun speedField(h: String, v: Double): EditText = EditText(this).apply {
        hint = h; setHintTextColor(0x80FFFFFF.toInt()); setTextColor(Color.WHITE)
        if (v > 0.0) setText(if (v == v.toLong().toDouble()) v.toLong().toString() else v.toString())
        inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL
        textDirection = View.TEXT_DIRECTION_LOCALE
        background = GradientDrawable().apply { setColor(SURF2); cornerRadius = dp(14).toFloat() }
        setPadding(dp(12), dp(10), dp(12), dp(10))
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) }
    }

    private fun parseMbps(t: String): Double? {
        val x = t.trim().replace(',', '.').replace('٫', '.')
        if (x.isEmpty()) return 0.0
        return x.toDoubleOrNull()
    }

    private fun dlgBox(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL; layoutDirection = View.LAYOUT_DIRECTION_RTL; setPadding(dp(18), dp(8), dp(18), 0)
    }

    private fun openSettings() {
        if (!Prot.hasPass) { newPassDialog(null) { page = 1; Prot.touch(); build() }; return }
        askPassDialog("الإعدادات مقفولة", "اكتب كلمة السر") { page = 1; Prot.touch(); build() }
    }

    /** أول مرة (old == null) أو تغيير كلمة السر (old = القديمة اللي اتأكدت) */
    private fun newPassDialog(old: String?, done: () -> Unit) {
        val box = dlgBox()
        box.addView(tv(if (old == null) "أول مرة تفتح الإعدادات: اعمل كلمة سر (4 حروف/أرقام على الأقل). هتتطلب كل مرة تفتح الإعدادات.\nلو نسيتها مفيش طريقة ترجّعها." else "اكتب كلمة السر الجديدة مرتين", 13f, MUTED))
        val a = passField("كلمة السر"); val b = passField("اكتبها تاني")
        box.addView(a); box.addView(b)
        val d = android.app.AlertDialog.Builder(this).setTitle(if (old == null) "اعمل كلمة سر للإعدادات" else "كلمة سر جديدة").setView(box)
            .setPositiveButton("حفظ", null).setNegativeButton("إلغاء", null).create()
        d.setOnShowListener {
            val ok = d.getButton(android.app.AlertDialog.BUTTON_POSITIVE)
            ok.setOnClickListener {
                val p1 = a.text.toString(); val p2 = b.text.toString()
                when {
                    p1.length < 4 -> toast("كلمة السر لازم 4 حروف/أرقام على الأقل")
                    p1 != p2 -> toast("الكلمتين مش زي بعض")
                    old != null && p1 == old -> toast("دي نفس كلمة السر القديمة")
                    else -> {
                        ok.isEnabled = false
                        Thread {
                            val good = try { Prot.setPass(p1); true } catch (e: Exception) { false }
                            runOnUiThread {
                                ok.isEnabled = true
                                if (good) { try { d.dismiss() } catch (e: Exception) {}; toast(if (old == null) "اتعملت ✓" else "كلمة السر اتغيرت ✓"); done() }
                                else toast("مقدرتش أحفظها — جرّب تاني")
                            }
                        }.start()
                    }
                }
            }
        }
        d.show()
    }

    private fun waitTxt(ms: Long): String = if (ms < 60_000L) "${(ms + 999) / 1000} ثانية" else "${(ms + 59_999) / 60_000} دقيقة"

    private fun askPassDialog(title: String, msg: String, done: (String) -> Unit) {
        val left = Prot.lockLeft()
        if (left > 0) { toast("محاولات غلط كتير — استنى " + waitTxt(left)); return }
        val box = dlgBox()
        box.addView(tv(msg, 13f, MUTED))
        val a = passField("كلمة السر"); box.addView(a)
        val d = android.app.AlertDialog.Builder(this).setTitle(title).setView(box)
            .setPositiveButton("فتح", null).setNegativeButton("إلغاء", null).create()
        d.setOnShowListener {
            val ok = d.getButton(android.app.AlertDialog.BUTTON_POSITIVE)
            ok.setOnClickListener {
                val p = a.text.toString()
                if (p.isEmpty()) { toast("اكتب كلمة السر"); return@setOnClickListener }
                ok.isEnabled = false
                Thread {
                    val good = Prot.check(p)
                    runOnUiThread {
                        ok.isEnabled = true
                        when {
                            good -> { try { d.dismiss() } catch (e: Exception) {}; done(p) }
                            Prot.lockLeft() > 0 -> { try { d.dismiss() } catch (e: Exception) {}; toast("محاولات غلط كتير — استنى " + waitTxt(Prot.lockLeft())) }
                            else -> { a.setText(""); toast("كلمة السر غلط") }
                        }
                    }
                }.start()
            }
        }
        d.show()
    }

    private fun protRow(box: LinearLayout, on: Boolean, title: String, why: String, onTap: () -> Unit, note: String? = null) {
        val row = LinearLayout(this); row.orientation = LinearLayout.VERTICAL
        row.setPadding(0, dp(8), 0, dp(8))
        row.addView(tv((if (on) "✓  " else "○  ") + title + (if (on) " — شغالة" else " — مقفولة"), 15f, if (on) OK else Color.WHITE, true))
        row.addView(tv(why, 12.5f, MUTED))
        if (note != null) row.addView(tv(note, 12.5f, BAD, true))
        row.addView(btn(if (on) "اقفلها" else "شغّلها", !on) { Prot.touch(); onTap() })
        box.addView(row)
    }

    private fun buildSettings() {
        Prot.touch()
        val top = LinearLayout(this); top.orientation = LinearLayout.HORIZONTAL; top.gravity = Gravity.CENTER_VERTICAL
        val t = tv("⚙ الإعدادات", 24f, GOLD, true)
        t.layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        top.addView(t)
        val lockB = btn("🔒 قفل ورجوع") { page = 0; Prot.lock(); build() }
        lockB.layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        top.addView(lockB)
        root.addView(top)
        trustedCard()
        pfCard()

        // الجهاز
        val dc = card()
        dc.addView(tv("الجهاز", 15f, Color.WHITE, true))
        dc.addView(tv("الاسم: " + Cfg.name, 13f, MUTED))
        dc.addView(btn("تغيير الاسم") { Prot.touch(); renameDialog() })
        val n = Cfg.tokens().length()
        dc.addView(tv("مربوط مع A2R Home: $n " + (if (n == 1) "موبايل" else "موبايلات"), 13f, if (n > 0) OK else MUTED))
        dc.addView(btn("كود الربط (A2R Home)") { Prot.touch(); codeDialog() })
        root.addView(dc)

        // الحماية
        val pc = card()
        pc.addView(tv("الحماية", 15f, Color.WHITE, true))
        pc.addView(tv("كل واحدة بزرار لوحدها على الجهاز ده. على موبايل عليه تطبيق بنك أو محفظة: لو حاجة عملت مشكلة اقفلها هنا.", 12.5f, MUTED))
        val adm = Prot.adminOn(this)
        protRow(pc, adm, "منع المسح",
            "طول ما دي شغالة، الموبايل مش هيسمح يتمسح A2R Link غير لما تتقفل الأول. نادرًا تطبيق بنك بيعترض عليها — لو حصل اقفلها على الجهاز ده.",
            {
                if (Prot.adminOn(this)) {
                    Prot.adminOff(this); toast("اتقفلت — Link ينفع يتمسح عادي دلوقتي")
                    Handler(Looper.getMainLooper()).postDelayed({ build() }, 600)
                } else {
                    try {
                        startActivityForResult(Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
                            .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, Prot.adminComp(this))
                            .putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, "علشان A2R Link ميتمسحش من الجهاز ده غير بكلمة سر الإعدادات. مش بيقفل الشاشة ولا بيمسح أي حاجة."), 78)
                    } catch (e: Exception) { toast("الموبايل ده مش بيدعم «مدير الجهاز»") }
                }
            })
        val acc = Perm.access(this)
        protRow(pc, Prot.guardOn, "قفل صفحات الإعدادات",
            "لو حد فتح صفحة A2R Link في إعدادات الموبايل (إيقاف إجباري، إلغاء التثبيت، مسح البيانات، تسهيل الاستخدام، مدير الجهاز، الوصول لبيانات الاستخدام) بيرجع للشاشة الرئيسية. " +
                "لما تفتح الإعدادات هنا بكلمة السر، بتاخد دقيقتين تقدر تدخل فيهم الصفحات دي عادي. بتستخدم نفس «تسهيل الاستخدام — المواقع» اللي شغال أصلاً، من غير صلاحية جديدة.",
            { Prot.guardOn = !Prot.guardOn; build() },
            if (Prot.guardOn && !acc) "✗ مش شغالة دلوقتي: لازم «تسهيل الاستخدام — المواقع» يبقى مفعّل" else null)
        if (!acc) pc.addView(permBtn("افتح تسهيل الاستخدام") { Prot.touch(); open(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) })
        pc.addView(tv("لو Link وقف أو اتقفل وهو على واي فاي البيت، A2R Home بيبعتلك إشعار «A2R Link مش شغال على …» — إشعار بس، من غير حظر.", 12.5f, MUTED))
        root.addView(pc)

        // تحديد السرعة (VPN محلي اختياري — مقفول افتراضيًا)
        val spc = card()
        spc.addView(tv("تحديد السرعة (VPN محلي)", 15f, Color.WHITE, true))
        spc.addView(tv("بيحدد سرعة نت الجهاز ده بس (تنزيل ورفع بالميجا/ثانية، و0 يعني من غير حد في الاتجاه ده). " +
            "الترافيك بيعدّي جوه الجهاز وبيطلع من نفس الشبكة — مفيش سيرفر برّه. Link نفسه برّه التحديد علشان الربط ونقل الملفات والتحديث ميتأثروش. " +
            "مقفول من الأول، وبيتفعّل من هنا أو من A2R Home للجهاز ده. أول مرة النظام هيسألك إذن VPN. لو تطبيق VPN تاني اشتغل، ده هيقف.", 12.5f, MUTED))
        spc.addView(tv(when {
            !Speed.on -> "الحالة: مقفول"
            Speed.running -> "الحالة: شغال ✓ — " + Speed.ratesTxt()
            else -> "الحالة: مستني التفعيل ⏳ — " + Speed.ratesTxt()
        } + if (Speed.on && Speed.src == "home") " (من A2R Home)" else "", 13.5f, if (Speed.running) OK else GOLD, true))
        val downE = speedField("سرعة التنزيل (ميجا/ثانية) — 0 = من غير حد", Speed.down)
        val upE = speedField("سرعة الرفع (ميجا/ثانية) — 0 = من غير حد", Speed.up)
        spc.addView(downE); spc.addView(upE)
        spc.addView(btn(if (Speed.on) "احفظ السرعات" else "شغّل تحديد السرعة", true) {
            Prot.touch()
            val d = parseMbps(downE.text.toString()); val u = parseMbps(upE.text.toString())
            if (d == null || u == null) toast("اكتب أرقام صح (مثلاً 2 أو 0.5)")
            else if (d <= 0.0 && u <= 0.0) toast("حط حد في اتجاه واحد على الأقل — 0 في الاتنين يعني مفيش تحديد")
            else {
                Speed.apply(this, true, d, u, "manual")
                toast(if (Speed.running) "اتحفظ وشغال ✓" else "اتحفظ — وافق على إذن الـVPN علشان يشتغل")
                build(); maybeAskSpeed(true)
            }
        })
        if (Speed.on) spc.addView(btn("اقفل تحديد السرعة") {
            Prot.touch(); Speed.apply(this, false, null, null, "manual"); toast("اتقفل"); build()
        })
        root.addView(spc)

        // كلمة السر
        val wc = card()
        wc.addView(tv("كلمة السر", 15f, Color.WHITE, true))
        wc.addView(btn("غيّر كلمة السر") {
            Prot.touch()
            askPassDialog("غيّر كلمة السر", "اكتب كلمة السر القديمة") { old -> newPassDialog(old) { build() } }
        })
        wc.addView(tv("لو نسيتها مفيش طريقة ترجّعها: الحل الوحيد مسح بيانات Link أو مسحه وتثبيته تاني، وده بيلغي الربط مع A2R Home. ولو «منع المسح» و«قفل صفحات الإعدادات» شغالين محدش يقدر يعمل كده غير بكلمة السر.", 12.5f, MUTED))
        root.addView(wc)

        // التحديث
        val uc = card()
        uc.addView(tv("التحديث", 15f, Color.WHITE, true))
        uc.addView(tv("النسخة اللي عندك: v" + (upd?.curName()?.ifEmpty { null } ?: VERSION), 13f, MUTED))
        uc.addView(btn(upd?.buttonLabel() ?: "دوّر على تحديث") { Prot.touch(); upd?.check(true) })
        upd?.lastErr?.let { uc.addView(tv("✗ آخر محاولة تحديث وقفت: $it", 13f, BAD, true)) }
        uc.addView(tv("بيسأل GitHub عن آخر نسخة بس. التثبيت دايمًا بيسألك الأول (شاشة التثبيت بتاعة أندرويد)، وبياناتك والربط مش بيتمسحوا.", 12.5f, MUTED))
        root.addView(uc)
    }

    private fun renameDialog() {
        val e = nameField(if (Cfg.named) Cfg.name else "")
        val box = LinearLayout(this); box.orientation = LinearLayout.VERTICAL; box.setPadding(dp(18), dp(8), dp(18), 0)
        box.addView(tv("هيظهر بيه في A2R Home", 12.5f, MUTED)); box.addView(e)
        val d = android.app.AlertDialog.Builder(this).setTitle("تغيير الاسم").setView(box)
            .setPositiveButton("حفظ", null).setNegativeButton("إلغاء", null).create()
        d.setOnShowListener {
            d.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val v = e.text.toString().trim()
                if (v.isEmpty()) toast("اكتب اسم للجهاز") else { Cfg.name = v; toast("اتحفظ ✓"); d.dismiss(); build() }
            }
        }
        d.show()
    }

    private fun codeDialog() {
        val sv = ScrollView(this)
        val box = LinearLayout(this); box.orientation = LinearLayout.VERTICAL
        box.layoutDirection = View.LAYOUT_DIRECTION_RTL
        box.setBackgroundColor(SURF); box.setPadding(dp(16), dp(12), dp(16), dp(12))
        sv.addView(box)
        val d = android.app.AlertDialog.Builder(this).setView(sv).setNegativeButton("قفل", null).create()
        fun render() { box.removeAllViews(); linkContent(box) { d.dismiss() } ; }
        linkRender = { render() }
        d.setOnDismissListener { linkRender = null; build() }
        render()
        d.show()
    }

    private var linkRender: (() -> Unit)? = null

    /** محتوى كارت الربط — بيتستخدم في الشاشة (قبل أول ربط) وفي ⋮ «كود الربط». dismiss != null يعني جوه الدايالوج */
    private fun linkContent(lc: LinearLayout, dismiss: (() -> Unit)?) {
        val refresh = { if (dismiss != null) linkRender?.invoke() else build() }
        lc.addView(tv("الربط مع A2R Home", 15f, Color.WHITE, true))
        val ips = Server.localIps()
        lc.addView(tv(if (ips.isEmpty()) "الجهاز مش متوصل بالواي فاي" else "عنوان الجهاز: " + ips.joinToString("  •  "), 13f, MUTED))
        lc.addView(tv("في A2R Home: الشبكة ← «استهلاك الأجهزة» ← «ضيف جهاز» واكتب الكود ده:", 13f, MUTED))
        val now = System.currentTimeMillis()
        lc.addView(tv(if (now < Cfg.lockedUntil) "------" else Cfg.code, 38f, GOLD, true, true).apply { typeface = Typeface.MONOSPACE; setTypeface(typeface, Typeface.BOLD) })
        if (now < Cfg.lockedUntil) lc.addView(tv("محاولات غلط كتير — استنى دقيقة", 12.5f, BAD, center = true))
        val n = Cfg.tokens().length()
        lc.addView(tv("مربوط مع: $n " + (if (n == 1) "موبايل" else "موبايلات") +
            (if (Server.lastPull > 0) "  •  آخر سحب: " + android.text.format.DateFormat.format("dd/MM HH:mm", Server.lastPull) else ""), 13f, if (n > 0) OK else MUTED))
        lc.addView(btn("كود جديد") { Cfg.newCode(); refresh() })
        if (n > 0) lc.addView(btn("إلغاء ربط الكل") {
            android.app.AlertDialog.Builder(this).setMessage("تلغي الربط؟ A2R Home هيحتاج الكود تاني.")
                .setPositiveButton("إلغاء الربط") { _, _ -> Cfg.clearTokens(); if (dismiss != null) dismiss() else build() }.setNegativeButton("لا", null).show()
        })

    }

    private fun loadSummary() {
        val box = summaryBox ?: return
        Thread {
            val r = try { Usage.report(this, 1, Pure.dayStart(System.currentTimeMillis())) } catch (e: Exception) { null }
            runOnUiThread {
                if (summaryBox !== box) return@runOnUiThread
                box.removeAllViews()
                if (r == null) { box.addView(tv("مقدرتش أحسب دلوقتي", 13f, BAD)); return@runOnUiThread }
                val d = r.optJSONArray("days")?.optJSONObject(0)
                box.addView(tv("واي فاي: " + Pure.fmtBytes(d?.optLong("w") ?: 0) + "   •   باقة: " + Pure.fmtBytes(d?.optLong("m") ?: 0), 14f, GOLD, true))
                val apps = r.optJSONArray("apps") ?: JSONArray()
                val l = (0 until apps.length()).map { apps.getJSONObject(it) }.sortedByDescending { it.optLong("w") + it.optLong("m") }.take(5)
                if (l.isNotEmpty()) box.addView(tv("أكتر التطبيقات:", 13f, MUTED))
                for (a in l) box.addView(tv("• " + a.optString("n") + " — " + Pure.fmtBytes(a.optLong("w") + a.optLong("m")) + (if (a.optLong("fg") > 0) "  (" + Pure.fmtDur(a.optLong("fg")) + ")" else ""), 13f))
                val s = r.optJSONArray("sites") ?: JSONArray()
                if (s.length() > 0) box.addView(tv("آخر المواقع:", 13f, MUTED))
                for (i in maxOf(0, s.length() - 5) until s.length()) {
                    val o = s.getJSONObject(s.length() - 1 - (i - maxOf(0, s.length() - 5)))
                    box.addView(tv("• " + o.optString("h") + "  " + android.text.format.DateFormat.format("HH:mm", o.optLong("t")), 13f))
                }
                if (!Perm.usage(this)) box.addView(tv("فعّل «الوصول لبيانات الاستخدام» علشان تفاصيل التطبيقات تظهر", 12.5f, BAD))
            }
        }.start()
    }

    // ====================== 1.7: نقل الملفات (الشاشات) ======================
    private lateinit var frame: android.widget.FrameLayout
    private lateinit var sv: ScrollView
    private var pickView: View? = null
    private val sel = LinkedHashMap<String, XSel>()
    private var pickTab = 0
    private var viewJob: String? = null
    private var viewIn: String? = null
    private val live = ArrayList<() -> Unit>()
    private var sig = ""
    private var lastAsk = ""
    private var lastPfAsk = ""
    private var trustBox = false
    private var histFilter = 0
    @Volatile private var resumed = false
    private var radarPeers = LinkedHashMap<String, Pair<XPeer, Long>>()
    private var radarView: XRadar? = null
    private var radarMsg: TextView? = null
    private var nearbyBox: LinearLayout? = null
    private val thumbs = object : android.util.LruCache<String, Bitmap>(maxOf(2 * 1024, (Runtime.getRuntime().maxMemory() / 1024 / 12).toInt())) {
        override fun sizeOf(k: String, v: Bitmap) = maxOf(1, v.byteCount / 1024)
    }
    private val loader = Executors.newFixedThreadPool(2)

    private fun stateSig(): String {
        val sb = StringBuilder()
        Xfer.recv.asking()?.let { sb.append("A").append(it.id) }
        for (o in Xfer.recv.snapshot()) sb.append(o.id).append(o.state[0]).append(if (o.startAt > 0) "s" else "")
        for (j in Xfer.jobs) sb.append(j.id).append(j.state)
        sb.append(Xfer.history().length()).append(Xfer.trusted().length())
        Pf.asking()?.let { sb.append("P").append(it.id) }
        sb.append(Pf.trust().length())
        return sb.toString()
    }

    private fun onUiChanged() {
        if (Speed.on && Speed.pending && resumed) maybeAskSpeed(false)
        val a = Xfer.recv.asking()
        if (a != null && a.id != lastAsk && page in intArrayOf(0, 3, 4, 5, 6, 7)) { lastAsk = a.id; trustBox = false; page = 5; build(); return }
        val pa = Pf.asking()
        if (pa != null && pa.id != lastPfAsk && page in intArrayOf(0, 3, 4, 5, 6, 7)) { lastPfAsk = pa.id; page = 5; build(); return }
        val s = stateSig()
        if (s != sig && page != 2) build() else runLive()
    }
    private fun runLive() { for (f in ArrayList(live)) try { f() } catch (e: Exception) {} }

    private fun hasMedia(): Boolean = if (Build.VERSION.SDK_INT >= 33)
        Perm.has(this, "android.permission.READ_MEDIA_IMAGES") || (Build.VERSION.SDK_INT >= 34 && Perm.has(this, "android.permission.READ_MEDIA_VISUAL_USER_SELECTED"))
    else Perm.has(this, Manifest.permission.READ_EXTERNAL_STORAGE)
    private fun askMedia() {
        if (Build.VERSION.SDK_INT >= 33) requestPermissions(if (Build.VERSION.SDK_INT >= 34) arrayOf("android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO", "android.permission.READ_MEDIA_VISUAL_USER_SELECTED")
            else arrayOf("android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO"), 11)
        else if (Build.VERSION.SDK_INT >= 23) requestPermissions(arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE), 11)
    }

    private fun lp(w: Int, h: Int, wt: Float = 0f) = LinearLayout.LayoutParams(w, h, wt)
    private val MP = ViewGroup.LayoutParams.MATCH_PARENT
    private val WC = ViewGroup.LayoutParams.WRAP_CONTENT

    private fun rounded(color: Int, r: Int, stroke: Int = 0, sc: Int = 0) = GradientDrawable().apply { setColor(color); cornerRadius = dp(r).toFloat(); if (stroke > 0) setStroke(dp(stroke), sc) }

    private fun badge(name: String, isDir: Boolean = false, cnt: Int = 1): TextView {
        val ext = name.substringAfterLast('.', "").uppercase(Locale.ROOT).take(4)
        val k = Xfer.kindOf(name)
        val col = when {
            isDir -> 0xFF5A5F6B.toInt(); cnt > 1 -> 0xFF4A6FA5.toInt(); k == "img" -> 0xFF4A6FA5.toInt(); k == "vid" -> 0xFF6B4BA8.toInt()
            k == "app" -> 0xFF2F8F7A.toInt(); k == "aud" -> 0xFFB7782A.toInt(); ext == "PDF" -> 0xFFA5524A.toInt()
            ext.startsWith("XL") || ext == "CSV" -> 0xFF3E7D4E.toInt(); ext.startsWith("DOC") -> 0xFF3F64A8.toInt(); else -> 0xFF5A5F6B.toInt()
        }
        return TextView(this).apply {
            text = if (isDir) "📁" else if (cnt > 1) "$cnt" else ext.ifEmpty { "?" }
            textSize = if (cnt > 1) 15f else 11.5f; typeface = Typeface.DEFAULT_BOLD; setTextColor(Color.WHITE); gravity = Gravity.CENTER
            background = rounded(col, 12)
            layoutParams = lp(dp(44), dp(44)).apply { marginEnd = dp(10) }
        }
    }

    private fun chip(t: String, on: Boolean, click: () -> Unit): TextView = TextView(this).apply {
        text = t; textSize = 13.5f; typeface = Typeface.DEFAULT_BOLD; gravity = Gravity.CENTER
        setTextColor(if (on) 0xFF1A1405.toInt() else 0xFFE6E8EC.toInt())
        background = rounded(if (on) GOLD else SURF2, 18)
        setPadding(dp(14), dp(7), dp(14), dp(7))
        layoutParams = lp(WC, WC).apply { marginEnd = dp(6) }
        setOnClickListener { click() }
    }

    private fun topBar(title: String, onBack: () -> Unit, extra: View? = null): LinearLayout {
        val top = LinearLayout(this); top.orientation = LinearLayout.HORIZONTAL; top.gravity = Gravity.CENTER_VERTICAL
        val t = tv(title, 21f, Color.WHITE, true); t.layoutParams = lp(0, WC, 1f)
        top.addView(t)
        extra?.let { top.addView(it) }
        top.addView(TextView(this).apply { text = "✕"; textSize = 22f; setTextColor(MUTED); gravity = Gravity.CENTER; layoutParams = lp(dp(44), dp(44)); setOnClickListener { onBack() } })
        return top
    }

    private fun goPage(p: Int) { page = p; build() }

    // ---------------- الشاشة الرئيسية: كارت النقل ----------------
    private fun homeXfer() {
        val xc = card()
        xc.background = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM, intArrayOf(0xFF2A2412.toInt(), SURF)).apply { cornerRadius = dp(18).toFloat(); setStroke(dp(2), GOLD) }
        xc.setPadding(dp(14), dp(14), dp(14), dp(14))
        xc.addView(tv("⇅  نقل الملفات", 18f, GOLD, true))
        val row = LinearLayout(this); row.orientation = LinearLayout.HORIZONTAL
        row.layoutParams = lp(MP, dp(118)).apply { topMargin = dp(10) }
        fun tile(icon: String, label: String, filled: Boolean, on: () -> Unit) = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER
            background = if (filled) GradientDrawable(GradientDrawable.Orientation.TL_BR, intArrayOf(0xFFC98F22.toInt(), GOLD, 0xFFF5D27A.toInt())).apply { cornerRadius = dp(18).toFloat() }
                else rounded(0xFF15181E.toInt(), 18, 2, GOLD)
            addView(tv(icon, 24f, if (filled) 0xFF1A1405.toInt() else GOLD, true, true))
            addView(tv(label, 21f, if (filled) 0xFF1A1405.toInt() else GOLD, true, true))
            setOnClickListener { on() }
        }
        val send = tile("⬆", "إرسال", true) { sel.clear(); goPage(2) }
        send.layoutParams = lp(0, MP, 1f).apply { marginEnd = dp(5) }
        val recvT = tile("⬇", "استقبال", false) { goPage(5) }
        recvT.layoutParams = lp(0, MP, 1f).apply { marginStart = dp(5) }
        row.addView(send); row.addView(recvT)
        xc.addView(row)
        // جاهز للاستقبال
        val pill = LinearLayout(this); pill.orientation = LinearLayout.HORIZONTAL; pill.gravity = Gravity.CENTER_VERTICAL
        pill.background = rounded(0xFF15181E.toInt(), 14, 1, 0x22FFFFFF)
        pill.setPadding(dp(12), dp(10), dp(12), dp(10)); pill.layoutParams = lp(MP, WC).apply { topMargin = dp(10) }
        pill.addView(tv("●  ", 13f, OK, true))
        pill.addView(tv("جاهز للاستقبال باسم «${Cfg.name}»", 13.5f, Color.WHITE))
        xc.addView(pill)
        // طلب مستني
        Xfer.recv.asking()?.let { a ->
            val b = btn("📥 «${a.from}» عايز يبعتلك ${Xfer.offerLine(a)} — افتح") { goPage(5) }
            xc.addView(b)
        }
        // PF1: طلب وصول كمبيوتر لملفات التلفون مستني
        Pf.asking()?.let { a ->
            xc.addView(btn("💻 «${a.name}» عايز يوصل لملفات التلفون — افتح") { goPage(5) })
        }
        // نقل شغال
        for (j in Xfer.jobs.filter { it.active() }) xc.addView(miniRow("⬆ لـ «${j.peer.name}»", { j.got() to j.total }, { j.state }) { viewJob = j.id; viewIn = null; goPage(4) })
        for (o in Xfer.recv.snapshot().filter { it.state == "accepted" }) xc.addView(miniRow("⬇ من «${o.from}»", { o.got() to o.total }, { o.state }) { viewIn = o.id; viewJob = null; goPage(4) })
        if (Xfer.lastStatus.isNotEmpty()) xc.addView(tv(Xfer.lastStatus, 12.5f, MUTED))
        // أجهزة جنبك
        xc.addView(tv("أجهزة جنبك", 14f, Color.WHITE, true).apply { setPadding(0, dp(10), 0, 0) })
        val nb = LinearLayout(this); nb.orientation = LinearLayout.HORIZONTAL
        val hs = android.widget.HorizontalScrollView(this); hs.isHorizontalScrollBarEnabled = false; hs.addView(nb)
        xc.addView(hs); nearbyBox = nb
        fillNearby()
        // آخر النقل
        val groups = histGroups(0).take(3)
        if (groups.isNotEmpty()) {
            xc.addView(tv("آخر النقل", 14f, Color.WHITE, true).apply { setPadding(0, dp(10), 0, 0) })
            for (g in groups) xc.addView(histRow(g))
        }
        val r2 = LinearLayout(this); r2.orientation = LinearLayout.HORIZONTAL
        val hb = btn("🕘  السجل") { histFilter = 0; goPage(6) }; hb.layoutParams = lp(0, WC, 1f).apply { topMargin = dp(8); marginEnd = dp(4) }
        val fb = btn("📁  المستلمة") { openRecvFolder() }; fb.layoutParams = lp(0, WC, 1f).apply { topMargin = dp(8); marginStart = dp(4) }
        r2.addView(hb); r2.addView(fb); xc.addView(r2)
        if (Build.VERSION.SDK_INT >= 33 && !Perm.notif(this))
            xc.addView(permBtn("اسمح بالإشعارات (علشان طلبات الملفات توصلك)") { requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 10) })
        if (Build.VERSION.SDK_INT in 23..28 && !Perm.has(this, Manifest.permission.WRITE_EXTERNAL_STORAGE))
            xc.addView(permBtn("اسمح بحفظ الملفات المستلمة") { requestPermissions(arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE), 9) })
        root.addView(xc)
        if (System.currentTimeMillis() - Xfer.nearbyAt > 12_000) Thread { val l = Xfer.scan(1500); Xfer.nearby = l; Xfer.nearbyAt = System.currentTimeMillis(); runOnUiThread { fillNearby() } }.start()
    }

    private fun fillNearby() {
        val nb = nearbyBox ?: return
        nb.removeAllViews()
        if (Xfer.nearby.isEmpty()) { nb.addView(tv(if (Xfer.nearbyAt == 0L) "بيدوّر…" else "مفيش أجهزة A2R ظاهرة دلوقتي", 12.5f, MUTED)); return }
        for (p in Xfer.nearby) {
            val v = LinearLayout(this); v.orientation = LinearLayout.VERTICAL; v.gravity = Gravity.CENTER_HORIZONTAL
            v.setPadding(dp(6), dp(6), dp(6), dp(2)); v.layoutParams = lp(dp(84), WC)
            v.addView(TextView(this).apply {
                text = if (p.kind == "pc") "PC" else p.name.trim().take(1).uppercase(Locale.ROOT); textSize = 18f; typeface = Typeface.DEFAULT_BOLD; gravity = Gravity.CENTER
                setTextColor(0xFF1A1405.toInt()); background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(if (p.kind == "pc") 0xFFD9D9D9.toInt() else 0xFFF5D27A.toInt()) }
                layoutParams = LinearLayout.LayoutParams(dp(50), dp(50))
            })
            v.addView(tv(p.name.take(14), 11.5f, Color.WHITE, center = true))
            v.setOnClickListener { sel.clear(); toast("اختار اللي هتبعته لـ «${p.name}»"); preferPeer = p; goPage(2) }
            nb.addView(v)
        }
    }
    private var preferPeer: XPeer? = null

    private fun miniRow(title: String, prog: () -> Pair<Long, Long>, st: () -> String, on: () -> Unit): LinearLayout {
        val r = LinearLayout(this); r.orientation = LinearLayout.VERTICAL
        r.background = rounded(SURF2, 14, 1, 0x55E6B24A); r.setPadding(dp(12), dp(8), dp(12), dp(10))
        r.layoutParams = lp(MP, WC).apply { topMargin = dp(8) }
        val t = tv(title, 13.5f, Color.WHITE, true); r.addView(t)
        val bar = XBar(this); bar.layoutParams = lp(MP, dp(7)).apply { topMargin = dp(6) }; r.addView(bar)
        val upd = { val (g, tt) = prog(); bar.frac = if (tt > 0) g.toFloat() / tt else 0f; t.text = title + "  •  " + (if (st() == "waiting") "مستني القبول" else "${if (tt > 0) g * 100 / tt else 0}%") }
        upd(); live.add(upd)
        r.setOnClickListener { on() }
        return r
    }

    // ---------------- اختيار الملفات ----------------
    private val TABS = arrayOf("صور", "فيديو", "تطبيقات", "ملفات", "مستندات")
    private var selInfo: TextView? = null
    private var selNext: Button? = null

    private fun selSum(): Long = sel.values.fold(0L) { a, s -> a + s.s }
    private fun updSel() {
        selInfo?.text = "${sel.size} ${if (sel.size == 1) "ملف متحدد" else "ملفات متحددة"}\nالحجم ${XP.fmtBytes(selSum())}"
        selNext?.isEnabled = sel.isNotEmpty(); selNext?.alpha = if (sel.isEmpty()) 0.5f else 1f
    }

    private fun showPick() {
        sv.visibility = View.GONE
        pickView?.let { frame.removeView(it) }
        val v = LinearLayout(this); v.orientation = LinearLayout.VERTICAL; v.layoutDirection = View.LAYOUT_DIRECTION_RTL
        v.setBackgroundColor(BG); v.setPadding(dp(12), dp(12), dp(12), dp(10))
        v.addView(topBar("اختار اللي هتبعته", { sel.clear(); goPage(0) }))
        val tabs = LinearLayout(this); tabs.orientation = LinearLayout.HORIZONTAL
        for ((k, t) in TABS.withIndex()) tabs.addView(chip(t, k == pickTab) { pickTab = k; showPick() })
        val hs = android.widget.HorizontalScrollView(this); hs.isHorizontalScrollBarEnabled = false; hs.addView(tabs)
        hs.layoutParams = lp(MP, WC).apply { topMargin = dp(6); bottomMargin = dp(6) }
        v.addView(hs)
        val content = android.widget.FrameLayout(this); content.layoutParams = lp(MP, 0, 1f)
        v.addView(content)
        // تحت: العدد والحجم + التالي
        val bot = LinearLayout(this); bot.orientation = LinearLayout.HORIZONTAL; bot.gravity = Gravity.CENTER_VERTICAL
        bot.background = rounded(SURF, 16, 1, 0x22FFFFFF); bot.setPadding(dp(14), dp(10), dp(14), dp(10))
        bot.layoutParams = lp(MP, WC).apply { topMargin = dp(8) }
        val info = tv("", 14f, Color.WHITE, true); info.layoutParams = lp(0, WC, 1f); bot.addView(info); selInfo = info
        val nx = sendBtn("التالي ←") { if (sel.isNotEmpty()) { if (preferPeer != null) { val p = preferPeer!!; preferPeer = null; startSend(p) } else goPage(3) } }
        nx.layoutParams = lp(WC, WC); nx.setPadding(dp(22), dp(10), dp(22), dp(10)); bot.addView(nx); selNext = nx
        v.addView(bot)
        frame.addView(v, android.widget.FrameLayout.LayoutParams(MP, MP))
        pickView = v
        updSel()
        when (pickTab) { 0 -> mediaTab(content, false); 1 -> mediaTab(content, true); 2 -> appsTab(content); 3 -> filesTab(content, false); else -> filesTab(content, true) }
    }

    private fun msgBox(content: android.widget.FrameLayout, msg: String, vararg btns: Pair<String, () -> Unit>) {
        val b = LinearLayout(this); b.orientation = LinearLayout.VERTICAL; b.setPadding(dp(8), dp(20), dp(8), dp(8))
        b.addView(tv(msg, 14f, MUTED, center = true))
        for ((t, f) in btns) b.addView(btn(t) { f() })
        val s = ScrollView(this); s.addView(b); content.addView(s)
    }

    private fun systemPicker(type: String, mimes: Array<String>? = null) {
        if (Build.VERSION.SDK_INT >= 33 && (type == "image/*" || type == "video/*")) {
            try {
                startActivityForResult(Intent("android.provider.action.PICK_IMAGES").apply {
                    if (type == "video/*") this.type = "video/*"
                    putExtra("android.provider.extra.PICK_IMAGES_MAX", 100)
                }, 77); return
            } catch (e: Exception) {}
        }
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE); this.type = type; putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
            if (mimes != null) putExtra(Intent.EXTRA_MIME_TYPES, mimes)
        }
        try { startActivityForResult(i, 77) } catch (e: Exception) {
            try { startActivityForResult(Intent.createChooser(Intent(Intent.ACTION_GET_CONTENT).apply { addCategory(Intent.CATEGORY_OPENABLE); this.type = type; putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true) }, "اختار من…"), 77) }
            catch (x: Exception) { toast("مفيش مدير ملفات على الجهاز") }
        }
    }

    private class Media(val ids: LongArray, val names: Array<String>, val sizes: LongArray, val dur: LongArray, val mod: LongArray)

    private fun mediaTab(content: android.widget.FrameLayout, video: Boolean) {
        val pickerName = if (video) "اختار فيديوهات من منتقي النظام" else "اختار صور من منتقي النظام"
        if (!hasMedia()) {
            msgBox(content, "علشان الصور والفيديوهات تظهر هنا محتاج إذن «الصور والفيديو». أو استخدم منتقي النظام من غير أي إذن.",
                "اسمح بالصور والفيديو" to { askMedia() }, pickerName to { systemPicker(if (video) "video/*" else "image/*") })
            return
        }
        val wrap = LinearLayout(this); wrap.orientation = LinearLayout.VERTICAL
        val head = LinearLayout(this); head.orientation = LinearLayout.HORIZONTAL; head.gravity = Gravity.CENTER_VERTICAL
        val cnt = tv("بيحمّل…", 12.5f, MUTED); cnt.layoutParams = lp(0, WC, 1f); head.addView(cnt)
        val allB = tv("حدد الكل", 13f, GOLD, true); allB.setPadding(dp(8), dp(6), dp(8), dp(6)); head.addView(allB)
        val sysB = tv("منتقي النظام", 13f, GOLD, true); sysB.setPadding(dp(8), dp(6), dp(8), dp(6)); sysB.setOnClickListener { systemPicker(if (video) "video/*" else "image/*") }; head.addView(sysB)
        wrap.addView(head)
        val grid = android.widget.GridView(this); grid.numColumns = 3; grid.horizontalSpacing = dp(6); grid.verticalSpacing = dp(6)
        grid.stretchMode = android.widget.GridView.STRETCH_COLUMN_WIDTH; grid.layoutParams = lp(MP, 0, 1f)
        wrap.addView(grid)
        content.addView(wrap)
        val tab = pickTab
        Thread {
            val m = queryMedia(video)
            runOnUiThread {
                if (page != 2 || pickTab != tab) return@runOnUiThread
                cnt.text = "${m.ids.size} ${if (video) "فيديو" else "صورة"}"
                val base = if (video) MediaStore.Video.Media.EXTERNAL_CONTENT_URI else MediaStore.Images.Media.EXTERNAL_CONTENT_URI
                fun key(k: Int) = (if (video) "v" else "i") + m.ids[k]
                fun toggle(k: Int) {
                    val kk = key(k)
                    if (sel.containsKey(kk)) sel.remove(kk)
                    else sel[kk] = XSel(kk, android.content.ContentUris.withAppendedId(base, m.ids[k]), null, m.names[k], m.sizes[k], "", if (video) "vid" else "img", "m" + m.mod[k])
                    updSel()
                }
                val ad = object : android.widget.BaseAdapter() {
                    override fun getCount() = m.ids.size
                    override fun getItem(p: Int): Any = m.ids[p]
                    override fun getItemId(p: Int) = m.ids[p]
                    override fun getView(p: Int, cv: View?, parent: ViewGroup?): View {
                        val cell = (cv as? android.widget.FrameLayout) ?: android.widget.FrameLayout(this@MainActivity).apply {
                            val w = (grid.width - dp(12)) / 3
                            layoutParams = android.widget.AbsListView.LayoutParams(MP, maxOf(dp(90), w))
                            background = rounded(SURF2, 10)
                            addView(android.widget.ImageView(this@MainActivity).apply { scaleType = android.widget.ImageView.ScaleType.CENTER_CROP; id = 1 }, android.widget.FrameLayout.LayoutParams(MP, MP))
                            addView(TextView(this@MainActivity).apply { id = 2; textSize = 12f; gravity = Gravity.CENTER; typeface = Typeface.DEFAULT_BOLD },
                                android.widget.FrameLayout.LayoutParams(dp(24), dp(24), Gravity.TOP or Gravity.START).apply { setMargins(dp(6), dp(6), dp(6), dp(6)) })
                            addView(TextView(this@MainActivity).apply { id = 3; textSize = 11f; setTextColor(Color.WHITE); setPadding(dp(5), dp(1), dp(5), dp(1)); background = rounded(0xAA000000.toInt(), 6) },
                                android.widget.FrameLayout.LayoutParams(WC, WC, Gravity.BOTTOM or Gravity.END).apply { setMargins(dp(6), dp(6), dp(6), dp(6)) })
                        }
                        val iv = cell.findViewById<android.widget.ImageView>(1)
                        val ck = cell.findViewById<TextView>(2)
                        val du = cell.findViewById<TextView>(3)
                        val on = sel.containsKey(key(p))
                        ck.text = if (on) "✓" else ""
                        ck.setTextColor(0xFF1A1405.toInt())
                        ck.background = GradientDrawable().apply { shape = GradientDrawable.OVAL; if (on) setColor(GOLD) else { setColor(0x33000000); setStroke(dp(2), Color.WHITE) } }
                        du.visibility = if (video && m.dur[p] > 0) View.VISIBLE else View.GONE
                        if (video) du.text = XP.fmtEta(m.dur[p] / 1000)
                        val tk = key(p)
                        iv.tag = tk
                        val bm = thumbs.get(tk)
                        if (bm != null) iv.setImageBitmap(bm) else {
                            iv.setImageDrawable(null)
                            val id = m.ids[p]
                            loader.execute {
                                if (iv.tag != tk) return@execute
                                val b = thumb(id, video)
                                if (b != null) thumbs.put(tk, b)
                                runOnUiThread { if (iv.tag == tk && b != null) iv.setImageBitmap(b) }
                            }
                        }
                        return cell
                    }
                }
                grid.adapter = ad
                grid.setOnItemClickListener { _, _, p, _ -> toggle(p); ad.notifyDataSetChanged() }
                allB.setOnClickListener {
                    val all = (0 until m.ids.size).all { sel.containsKey(key(it)) }
                    if (all) for (k in 0 until m.ids.size) sel.remove(key(k)) else for (k in 0 until minOf(m.ids.size, XP.MAX_FILES - sel.size + (0 until m.ids.size).count { sel.containsKey(key(it)) })) if (!sel.containsKey(key(k))) toggle(k)
                    updSel(); ad.notifyDataSetChanged()
                }
            }
        }.start()
    }

    private fun queryMedia(video: Boolean): Media {
        val uri = if (video) MediaStore.Video.Media.EXTERNAL_CONTENT_URI else MediaStore.Images.Media.EXTERNAL_CONTENT_URI
        val cols = if (video) arrayOf(MediaStore.MediaColumns._ID, MediaStore.MediaColumns.DISPLAY_NAME, MediaStore.MediaColumns.SIZE, MediaStore.Video.VideoColumns.DURATION, MediaStore.MediaColumns.DATE_MODIFIED)
            else arrayOf(MediaStore.MediaColumns._ID, MediaStore.MediaColumns.DISPLAY_NAME, MediaStore.MediaColumns.SIZE, MediaStore.MediaColumns.DATE_MODIFIED)
        val ids = ArrayList<Long>(); val names = ArrayList<String>(); val sizes = ArrayList<Long>(); val dur = ArrayList<Long>(); val mod = ArrayList<Long>()
        try {
            contentResolver.query(uri, cols, null, null, MediaStore.MediaColumns.DATE_MODIFIED + " DESC")?.use { q ->
                while (q.moveToNext() && ids.size < 6000) {
                    val sz = q.getLong(2); if (sz <= 0) continue
                    ids.add(q.getLong(0)); names.add(XP.cleanName(q.getString(1) ?: "media")); sizes.add(sz)
                    dur.add(if (video) q.getLong(3) else 0L); mod.add(q.getLong(if (video) 4 else 3))
                }
            }
        } catch (e: Exception) {}
        return Media(ids.toLongArray(), names.toTypedArray(), sizes.toLongArray(), dur.toLongArray(), mod.toLongArray())
    }

    private fun thumb(id: Long, video: Boolean): Bitmap? = try {
        if (Build.VERSION.SDK_INT >= 29) {
            val u = android.content.ContentUris.withAppendedId(if (video) MediaStore.Video.Media.EXTERNAL_CONTENT_URI else MediaStore.Images.Media.EXTERNAL_CONTENT_URI, id)
            contentResolver.loadThumbnail(u, android.util.Size(dp(110), dp(110)), null)
        } else {
            val o = android.graphics.BitmapFactory.Options().apply { inPreferredConfig = Bitmap.Config.RGB_565 }
            @Suppress("DEPRECATION")
            if (video) MediaStore.Video.Thumbnails.getThumbnail(contentResolver, id, MediaStore.Video.Thumbnails.MINI_KIND, o)
            else MediaStore.Images.Thumbnails.getThumbnail(contentResolver, id, MediaStore.Images.Thumbnails.MINI_KIND, o)
        }
    } catch (e: Throwable) { null }

    private class AppRow(val pkg: String, val label: String, val path: String, val size: Long, val split: Boolean, val ver: Long)

    private fun appsTab(content: android.widget.FrameLayout) {
        val wrap = LinearLayout(this); wrap.orientation = LinearLayout.VERTICAL
        val cnt = tv("بيحمّل التطبيقات…", 12.5f, MUTED); wrap.addView(cnt)
        val lv = android.widget.ListView(this); lv.divider = null; lv.layoutParams = lp(MP, 0, 1f)
        wrap.addView(lv); content.addView(wrap)
        Thread {
            val pm = packageManager
            val rows = ArrayList<AppRow>()
            try {
                for (ai in pm.getInstalledApplications(0)) {
                    val sys = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 && (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                    if (sys) continue
                    val f = File(ai.sourceDir ?: continue)
                    if (!f.canRead()) continue
                    val split = !ai.splitSourceDirs.isNullOrEmpty()
                    val ver = try { val pi = pm.getPackageInfo(ai.packageName, 0); if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode else { @Suppress("DEPRECATION") pi.versionCode.toLong() } } catch (e: Exception) { 0L }
                    rows.add(AppRow(ai.packageName, (try { pm.getApplicationLabel(ai).toString() } catch (e: Exception) { ai.packageName }).take(40), f.absolutePath, f.length(), split, ver))
                }
            } catch (e: Exception) {}
            rows.sortBy { it.label.lowercase(Locale.ROOT) }
            runOnUiThread {
                if (page != 2 || pickTab != 2) return@runOnUiThread
                cnt.text = "${rows.size} تطبيق • بيتبعت ملف الـ APK (التطبيقات المتقسّمة مينفعش تتبعت كملف واحد)"
                val ad = object : android.widget.BaseAdapter() {
                    override fun getCount() = rows.size
                    override fun getItem(p: Int): Any = rows[p]
                    override fun getItemId(p: Int) = p.toLong()
                    override fun getView(p: Int, cv: View?, parent: ViewGroup?): View {
                        val a = rows[p]
                        val r = LinearLayout(this@MainActivity); r.orientation = LinearLayout.HORIZONTAL; r.gravity = Gravity.CENTER_VERTICAL
                        r.setPadding(dp(6), dp(8), dp(6), dp(8))
                        val ic = android.widget.ImageView(this@MainActivity); ic.layoutParams = lp(dp(40), dp(40)).apply { marginEnd = dp(10) }
                        val tk = "app:" + a.pkg; ic.tag = tk
                        thumbs.get(tk)?.let { ic.setImageBitmap(it) } ?: loader.execute {
                            val b = try { val d = packageManager.getApplicationIcon(a.pkg); val bm = Bitmap.createBitmap(dp(40), dp(40), Bitmap.Config.ARGB_8888); val cv2 = Canvas(bm); d.setBounds(0, 0, bm.width, bm.height); d.draw(cv2); bm } catch (e: Throwable) { null }
                            if (b != null) thumbs.put(tk, b)
                            runOnUiThread { if (ic.tag == tk && b != null) ic.setImageBitmap(b) }
                        }
                        r.addView(ic)
                        val col = LinearLayout(this@MainActivity); col.orientation = LinearLayout.VERTICAL; col.layoutParams = lp(0, WC, 1f)
                        col.addView(tv(a.label, 14f, if (a.split) MUTED else Color.WHITE, true))
                        col.addView(tv(if (a.split) "متقسّم (Split APK) — مينفعش يتبعت كملف واحد" else XP.fmtBytes(a.size), 12f, if (a.split) 0xFFFFB45A.toInt() else MUTED))
                        r.addView(col)
                        val on = sel.containsKey(tk)
                        r.addView(TextView(this@MainActivity).apply {
                            text = if (on) "✓" else ""; gravity = Gravity.CENTER; setTextColor(0xFF1A1405.toInt()); typeface = Typeface.DEFAULT_BOLD
                            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; if (on) setColor(GOLD) else setStroke(dp(2), if (a.split) 0x44FFFFFF else MUTED) }
                            layoutParams = lp(dp(24), dp(24))
                        })
                        return r
                    }
                }
                lv.adapter = ad
                lv.setOnItemClickListener { _, _, p, _ ->
                    val a = rows[p]; val tk = "app:" + a.pkg
                    if (a.split) { toast("«${a.label}» متقسّم لأكتر من ملف — مينفعش يتبعت كـ APK واحد"); return@setOnItemClickListener }
                    if (sel.containsKey(tk)) sel.remove(tk)
                    else sel[tk] = XSel(tk, null, File(a.path), XP.cleanName(a.label + (if (a.ver > 0) "_v${a.ver}" else "") + ".apk"), a.size, "", "app", "v" + a.ver)
                    updSel(); ad.notifyDataSetChanged()
                }
            }
        }.start()
    }

    private val DOC_MIMES = arrayOf("application/pdf", "application/msword", "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.ms-excel", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "application/vnd.ms-powerpoint",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation", "text/plain", "text/csv", "application/rtf")

    private fun filesTab(content: android.widget.FrameLayout, docs: Boolean) {
        val wrap = LinearLayout(this); wrap.orientation = LinearLayout.VERTICAL
        if (docs) wrap.addView(btn("📄  اختار مستندات (PDF / Word / Excel…)", true) { systemPicker("*/*", DOC_MIMES) })
        else {
            wrap.addView(btn("📄  اختار ملفات من مدير الملفات", true) { systemPicker("*/*") })
            wrap.addView(btn("📁  فولدر كامل (بفولدراته)") {
                try { startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT_TREE), 79) } catch (e: Exception) { toast("الموبايل ده مش بيدعم اختيار فولدر") }
            })
        }
        val lv = android.widget.ListView(this); lv.divider = null; lv.layoutParams = lp(MP, 0, 1f)
        val label = tv("", 12.5f, MUTED); label.setPadding(0, dp(8), 0, dp(4)); wrap.addView(label)
        wrap.addView(lv)
        content.addView(wrap)
        val tab = pickTab
        // ملفات: اللي اتحدد من مدير الملفات/الفولدر — مستندات (أندرويد 12 وأقدم بإذن التخزين): كل المستندات اللي على الجهاز
        Thread {
            val rows = ArrayList<XSel>()
            if (docs && Build.VERSION.SDK_INT < 33 && Perm.has(this, Manifest.permission.READ_EXTERNAL_STORAGE)) {
                try {
                    val u = MediaStore.Files.getContentUri("external")
                    val where = MediaStore.MediaColumns.MIME_TYPE + " IN (" + DOC_MIMES.joinToString(",") { "?" } + ")"
                    contentResolver.query(u, arrayOf(MediaStore.MediaColumns._ID, MediaStore.MediaColumns.DISPLAY_NAME, MediaStore.MediaColumns.SIZE, MediaStore.MediaColumns.DATE_MODIFIED), where, DOC_MIMES, MediaStore.MediaColumns.DATE_MODIFIED + " DESC")?.use { q ->
                        while (q.moveToNext() && rows.size < 3000) {
                            val sz = q.getLong(2); if (sz <= 0) continue
                            val id = q.getLong(0)
                            rows.add(XSel("d$id", android.content.ContentUris.withAppendedId(u, id), null, XP.cleanName(q.getString(1) ?: "doc"), sz, "", "doc", "m" + q.getLong(3)))
                        }
                    }
                } catch (e: Exception) {}
            }
            runOnUiThread {
                if (page != 2 || pickTab != tab) return@runOnUiThread
                val picked = sel.values.filter { it.kind == "doc" || it.kind == "file" || it.r.isNotEmpty() }
                val all = LinkedHashMap<String, XSel>(); for (s in picked) all[s.key] = s; for (s in rows) if (!all.containsKey(s.key)) all[s.key] = s
                val list = all.values.toList()
                label.text = when {
                    list.isEmpty() && docs && Build.VERSION.SDK_INT < 33 && !Perm.has(this, Manifest.permission.READ_EXTERNAL_STORAGE) -> "اسمح بالتخزين علشان كل المستندات تظهر هنا، أو استخدم الزرار فوق"
                    list.isEmpty() -> "اللي هتختاره هيظهر هنا"
                    else -> "${list.size} ملف"
                }
                if (docs && Build.VERSION.SDK_INT in 23..32 && !Perm.has(this, Manifest.permission.READ_EXTERNAL_STORAGE)) wrap.addView(permBtn("اسمح بالتخزين (علشان المستندات تظهر)") { askMedia() }, 1)
                val ad = object : android.widget.BaseAdapter() {
                    override fun getCount() = list.size
                    override fun getItem(p: Int): Any = list[p]
                    override fun getItemId(p: Int) = p.toLong()
                    override fun getView(p: Int, cv: View?, parent: ViewGroup?): View {
                        val s = list[p]
                        val r = LinearLayout(this@MainActivity); r.orientation = LinearLayout.HORIZONTAL; r.gravity = Gravity.CENTER_VERTICAL
                        r.setPadding(dp(6), dp(8), dp(6), dp(8))
                        r.addView(badge(s.n))
                        val col = LinearLayout(this@MainActivity); col.orientation = LinearLayout.VERTICAL; col.layoutParams = lp(0, WC, 1f)
                        col.addView(tv(s.n, 14f, Color.WHITE, true).apply { maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.MIDDLE })
                        col.addView(tv((if (s.r.isNotEmpty()) "📁 ${s.r} • " else "") + XP.fmtBytes(s.s), 12f, MUTED))
                        r.addView(col)
                        val on = sel.containsKey(s.key)
                        r.addView(TextView(this@MainActivity).apply {
                            text = if (on) "✓" else ""; gravity = Gravity.CENTER; setTextColor(0xFF1A1405.toInt()); typeface = Typeface.DEFAULT_BOLD
                            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; if (on) setColor(GOLD) else setStroke(dp(2), MUTED) }
                            layoutParams = lp(dp(24), dp(24))
                        })
                        return r
                    }
                }
                lv.adapter = ad
                lv.setOnItemClickListener { _, _, p, _ -> val s = list[p]; if (sel.containsKey(s.key)) sel.remove(s.key) else sel[s.key] = s; updSel(); ad.notifyDataSetChanged() }
            }
        }.start()
    }

    private fun uriInfo(u: Uri): Triple<String, Long, Long> {
        var name = "file"; var size = -1L; var mod = 0L
        try {
            contentResolver.query(u, null, null, null, null)?.use { q ->
                if (q.moveToFirst()) {
                    val ni = q.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME); if (ni >= 0) name = q.getString(ni) ?: name
                    val si = q.getColumnIndex(android.provider.OpenableColumns.SIZE); if (si >= 0 && !q.isNull(si)) size = q.getLong(si)
                    val mi = q.getColumnIndex(android.provider.DocumentsContract.Document.COLUMN_LAST_MODIFIED); if (mi >= 0 && !q.isNull(mi)) mod = q.getLong(mi)
                }
            }
        } catch (e: Exception) {}
        return Triple(XP.cleanName(name), size, mod)
    }

    private fun addUris(uris: List<Uri>) {
        Thread {
            var bad = 0
            val add = ArrayList<XSel>()
            for (u in uris) {
                try { contentResolver.takePersistableUriPermission(u, Intent.FLAG_GRANT_READ_URI_PERMISSION) } catch (e: Exception) {}
                val (n, s, m) = uriInfo(u)
                if (s < 0) { bad++; continue }
                add.add(XSel("u" + u.toString(), u, null, n, s, "", Xfer.kindOf(n).let { if (it == "img" || it == "vid") it else "doc" }, if (m > 0) "m$m" else "u" + XP.sha1(u.toString()).take(12)))
            }
            runOnUiThread {
                for (x in add) if (sel.size < XP.MAX_FILES) sel[x.key] = x
                if (bad > 0) toast("$bad ملف مقدرتش أعرف حجمه — اتشال")
                if (page == 2) { if (pickTab < 3 && add.isNotEmpty()) pickTab = 3; showPick() }
            }
        }.start()
    }

    /** فولدر كامل: كل الملفات اللي جواه بفولدراتها (بالكتير 2000 ملف و8 مستويات) */
    private fun addTree(tree: Uri) {
        try { contentResolver.takePersistableUriPermission(tree, Intent.FLAG_GRANT_READ_URI_PERMISSION) } catch (e: Exception) {}
        toast("بيقرا الفولدر…")
        Thread {
            val out = ArrayList<XSel>()
            val rootId = android.provider.DocumentsContract.getTreeDocumentId(tree)
            var rootName = "Folder"
            try { contentResolver.query(android.provider.DocumentsContract.buildDocumentUriUsingTree(tree, rootId), arrayOf(android.provider.DocumentsContract.Document.COLUMN_DISPLAY_NAME), null, null, null)?.use { if (it.moveToFirst()) rootName = it.getString(0) ?: rootName } } catch (e: Exception) {}
            fun walk(docId: String, rel: String, depth: Int) {
                if (depth > 7 || out.size >= XP.MAX_FILES) return
                val ch = android.provider.DocumentsContract.buildChildDocumentsUriUsingTree(tree, docId)
                val kids = ArrayList<Pair<String, String>>()
                try {
                    contentResolver.query(ch, arrayOf(android.provider.DocumentsContract.Document.COLUMN_DOCUMENT_ID, android.provider.DocumentsContract.Document.COLUMN_DISPLAY_NAME, android.provider.DocumentsContract.Document.COLUMN_MIME_TYPE, android.provider.DocumentsContract.Document.COLUMN_SIZE, android.provider.DocumentsContract.Document.COLUMN_LAST_MODIFIED), null, null, null)?.use { q ->
                        while (q.moveToNext() && out.size < XP.MAX_FILES) {
                            val id = q.getString(0) ?: continue; val nm = q.getString(1) ?: "file"; val mt = q.getString(2) ?: ""
                            if (mt == android.provider.DocumentsContract.Document.MIME_TYPE_DIR) { kids.add(Pair(id, nm)); continue }
                            val sz = if (q.isNull(3)) -1L else q.getLong(3); if (sz < 0) continue
                            val u = android.provider.DocumentsContract.buildDocumentUriUsingTree(tree, id)
                            out.add(XSel("t" + u.toString(), u, null, XP.cleanName(nm), sz, rel, "file", "m" + q.getLong(4)))
                        }
                    }
                } catch (e: Exception) {}
                for ((id, nm) in kids) walk(id, XP.cleanRel("$rel/$nm") ?: rel, depth + 1)
            }
            walk(rootId, XP.cleanRel(rootName) ?: "Folder", 0)
            runOnUiThread {
                for (x in out) sel[x.key] = x
                toast("«$rootName»: ${out.size} ملف" + (if (out.size >= XP.MAX_FILES) " (أقصى عدد)" else ""))
                if (page == 2) { pickTab = 3; showPick() }
            }
        }.start()
    }

    // ---------------- الرادار: ابعت لمين؟ ----------------
    private fun buildRadar() {
        root.addView(topBar("ابعت لمين؟", { goPage(2) }, tv("${sel.size} ${if (sel.size == 1) "ملف" else "ملفات"} • ${XP.fmtBytes(selSum())}", 13f, MUTED, true)))
        val rv = XRadar(this); rv.layoutParams = lp(MP, (resources.displayMetrics.widthPixels * 1.0).toInt().coerceAtMost(dp(460)))
        rv.onPick = { p -> startSend(p) }
        root.addView(rv); radarView = rv
        val msg = tv("بيدوّر على الواي فاي… دوس على الجهاز علشان تبعتله", 13f, MUTED, center = true); root.addView(msg); radarMsg = msg
        val listBox = LinearLayout(this); listBox.orientation = LinearLayout.VERTICAL; root.addView(listBox)
        root.addView(btn("الجهاز مش ظاهر؟ اكتب رقمه على الشبكة") { ipDialog() })
        root.addView(tv("الجهاز التاني لازم يكون فاتح A2R Link (أو برنامج A2R PC) وعلى نفس الواي فاي.", 12f, MUTED, center = true))
        val upd = {
            val now = System.currentTimeMillis()
            val l = radarPeers.values.filter { now - it.second < 10_000 }.map { it.first }
            if (rv.peers.map { it.id } != l.map { it.id }) {
                rv.peers = l
                listBox.removeAllViews()
                for (p in l) listBox.addView(btn((if (p.kind == "pc") "💻 " else "📱 ") + p.name + "  (" + p.host + ")" + (if (p.kind != "pc" && p.xv < 2) " — نسخة قديمة" else "")) { startSend(p) })
            }
            msg.text = if (l.isEmpty()) "بيدوّر على الواي فاي…" else "دوس على الجهاز علشان تبعتله"
        }
        live.add(upd); upd()
        radarLoop()
    }

    @Volatile private var radarOn = false
    private fun radarLoop() {
        if (radarOn) return
        radarOn = true
        Thread {
            while (page == 3 && resumed) {
                val l = Xfer.scan(1200)
                val now = System.currentTimeMillis()
                runOnUiThread { for (p in l) radarPeers[p.id] = Pair(p, now); runLive() }
                try { Thread.sleep(1800) } catch (e: Exception) {}
            }
            radarOn = false
        }.start()
    }

    private fun ipDialog() {
        val box = dlgBox()
        box.addView(tv("اكتب عنوان الجهاز التاني على الشبكة (بيظهر في شاشة «استقبال» عنده)، مثلاً 192.168.1.20", 13f, MUTED))
        val e = EditText(this).apply { hint = "192.168.1.20"; setHintTextColor(0x80FFFFFF.toInt()); setTextColor(Color.WHITE); inputType = InputType.TYPE_CLASS_PHONE
            background = rounded(SURF2, 14); setPadding(dp(12), dp(10), dp(12), dp(10)); textDirection = View.TEXT_DIRECTION_LTR }
        box.addView(e)
        android.app.AlertDialog.Builder(this).setTitle("رقم الجهاز").setView(box).setNegativeButton("إلغاء", null).setPositiveButton("دوّر") { _, _ ->
            val ip = e.text.toString().trim()
            Thread {
                val p = Xfer.hello(ip)
                runOnUiThread {
                    if (p == null) toast("مفيش A2R بيرد على $ip — اتأكد من الرقم وإن التطبيق فاتح")
                    else { radarPeers[p.id] = Pair(p, System.currentTimeMillis() + 3_600_000L); runLive() }
                }
            }.start()
        }.show()
    }

    private fun srcOf(s: XSel): XSrc = if (s.file != null) FSrc(s.file, s.n, s.r, s.fp) else USrc(this, s.uri!!, s.n, s.r, s.s, s.fp)
    private fun metaOf(s: XSel): JSONObject = JSONObject().put("n", s.n).put("r", s.r).put("s", s.s).put("fp", s.fp).put("k", s.kind).also { if (s.file != null) it.put("f", s.file.absolutePath) else it.put("u", s.uri.toString()) }

    private var askedNotif = false
    /** إذن الإشعارات (أندرويد 13+): بنطلبه مرة أول نقل علشان إشعار التقدم/الإلغاء يبان — النقل بيبدأ في كل الأحوال */
    private fun ensureNotifPerm() {
        if (askedNotif || Build.VERSION.SDK_INT < 33 || Perm.notif(this)) return
        askedNotif = true
        try { requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 10) } catch (e: Exception) {}
    }

    private fun startSend(p: XPeer) {
        if (sel.isEmpty()) { goPage(2); return }
        ensureNotifPerm()
        val list = sel.values.toList()
        val meta = JSONObject().put("files", JSONArray().also { a -> list.forEach { a.put(metaOf(it)) } })
        val j = Xfer.startJob(this, p, list.map { srcOf(it) }, meta)
        sel.clear()
        viewJob = j.id; viewIn = null
        goPage(4)
    }

    /** «جرّب تاني» من السجل: طلب جديد لنفس الجهاز، والمستقبل بيكمّل من الأجزاء اللي وصلت */
    private fun retry(g: String) {
        val d = Xfer.retryData(g) ?: run { toast("البيانات بتاعة النقل ده مش موجودة — ابعته تاني من «إرسال»"); return }
        val fs = d.optJSONArray("files") ?: JSONArray()
        sel.clear()
        var lost = 0
        for (i in 0 until fs.length()) {
            val f = fs.optJSONObject(i) ?: continue
            val file = f.optString("f").ifEmpty { null }?.let { File(it) }
            val uri = f.optString("u").ifEmpty { null }?.let { Uri.parse(it) }
            val ok = if (file != null) file.canRead() else try { contentResolver.openInputStream(uri!!)?.close(); true } catch (e: Exception) { false }
            if (!ok) { lost++; continue }
            val k = "r$i" + (f.optString("f") + f.optString("u"))
            sel[k] = XSel(k, uri, file, f.optString("n"), f.optLong("s"), f.optString("r"), f.optString("k", "doc"), f.optString("fp"))
        }
        if (lost > 0) toast("$lost ملف مبقاش ينفع يتقري (الإذن راح أو اتمسح) — اختاره تاني")
        if (sel.isEmpty()) { goPage(2); return }
        val peer = XPeer.of(d.optJSONObject("peer"))
        if (peer == null) { goPage(3); return }
        toast("بيدوّر على «${peer.name}»…")
        Thread {
            val found = Xfer.scan(1500).firstOrNull { it.id == peer.id } ?: Xfer.hello(peer.host)?.takeIf { it.id == peer.id }
            runOnUiThread { if (found != null) startSend(found) else { toast("«${peer.name}» مش ظاهر دلوقتي — اختار الجهاز"); goPage(3) } }
        }.start()
    }

    // ---------------- شاشة النقل وهو شغال (الطرفين) ----------------
    private fun buildTransfer() {
        val j = viewJob?.let { Xfer.job(it) }
        val o = if (j == null) viewIn?.let { Xfer.recv.get(it) } else null
        if (j == null && o == null) { page = 0; build(); return }
        val out = j != null
        val other = if (out) j!!.peer.name else o!!.from
        root.addView(topBar(if (out) "بيبعت لـ «$other»" else "بيستقبل من «$other»", { goPage(0) }))
        val ring = XRing(this); ring.layoutParams = lp(MP, dp(200)).apply { topMargin = dp(8) }
        root.addView(ring)
        val stat = tv("", 13.5f, GOLD, true, true); root.addView(stat)
        val stats = LinearLayout(this); stats.orientation = LinearLayout.HORIZONTAL; stats.setPadding(0, dp(8), 0, dp(8))
        fun col(lbl: String): TextView { val c = LinearLayout(this); c.orientation = LinearLayout.VERTICAL; c.layoutParams = lp(0, WC, 1f); val v = tv("", 17f, Color.WHITE, true, true); c.addView(v); c.addView(tv(lbl, 12f, MUTED, center = true)); stats.addView(c); return v }
        val spV = col("السرعة"); val gotV = col("اتنقل"); val etaV = col("فاضل")
        spV.setTextColor(GOLD)
        root.addView(stats)
        val names = if (out) j!!.src.map { it.n } else o!!.files.map { if (it.savedName.isNotEmpty()) it.savedName else it.n }
        val sizes = if (out) j!!.src.map { it.s } else o!!.files.map { it.s }
        val rels = if (out) j!!.src.map { it.r } else o!!.files.map { it.r }
        val rowsV = ArrayList<Triple<Int, XBar, TextView>>()
        val shown = minOf(names.size, 60)
        for (k in 0 until shown) {
            val r = LinearLayout(this); r.orientation = LinearLayout.HORIZONTAL; r.gravity = Gravity.CENTER_VERTICAL
            r.background = rounded(SURF, 14, 1, 0x1FFFFFFF); r.setPadding(dp(10), dp(8), dp(10), dp(8)); r.layoutParams = lp(MP, WC).apply { topMargin = dp(6) }
            r.addView(badge(names[k]))
            val c = LinearLayout(this); c.orientation = LinearLayout.VERTICAL; c.layoutParams = lp(0, WC, 1f)
            val h = LinearLayout(this); h.orientation = LinearLayout.HORIZONTAL
            val nt = tv((if (rels[k].isNotEmpty()) rels[k] + "/" else "") + names[k], 13.5f, Color.WHITE, true).apply { maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.MIDDLE; layoutParams = lp(0, WC, 1f) }
            val st = tv("", 12f, MUTED)
            h.addView(nt); h.addView(st); c.addView(h)
            val bar = XBar(this); bar.layoutParams = lp(MP, dp(6)).apply { topMargin = dp(6) }; c.addView(bar)
            r.addView(c); root.addView(r)
            rowsV.add(Triple(k, bar, st))
        }
        if (names.size > shown) root.addView(tv("+ ${names.size - shown} كمان", 12.5f, MUTED, center = true))
        val btns = LinearLayout(this); btns.orientation = LinearLayout.HORIZONTAL; btns.layoutParams = lp(MP, WC).apply { topMargin = dp(10) }
        val cancelB = Button(this).apply {
            text = "إلغاء"; isAllCaps = false; textSize = 15f; typeface = Typeface.DEFAULT_BOLD; setTextColor(BAD)
            background = rounded(0x00000000, 14, 1, BAD); layoutParams = lp(0, WC, 1f).apply { marginEnd = dp(4) }
            setOnClickListener {
                android.app.AlertDialog.Builder(this@MainActivity).setMessage("توقف النقل؟ " + (if (out) "الجهاز التاني هيعرف إنك لغيت." else "«$other» هيعرف إنك لغيت، واللي وصل كامل هيفضل محفوظ."))
                    .setPositiveButton("وقّف") { _, _ -> if (out) j!!.cancel() else Xfer.recv.cancel(o!!.id, "me"); Xfer.kick() }.setNegativeButton("كمّل", null).show()
            }
        }
        val bgB = btn("خليها في الخلفية") { moveTaskToBack(true) }   // النقل بيكمل في الخلفية لوحده أصلًا، حتى من غير الزرار ده; bgB.layoutParams = lp(0, WC, 1f).apply { marginStart = dp(4) }
        btns.addView(cancelB); btns.addView(bgB); root.addView(btns)
        val endBox = LinearLayout(this); endBox.orientation = LinearLayout.VERTICAL; root.addView(endBox)
        var endShown = false
        val upd = {
            val st = if (out) j!!.state else o!!.state
            val got = if (out) j!!.got() else o!!.got(); val total = if (out) j!!.total else o!!.total
            val sp = if (out) j!!.speed else o!!.speed; val eta = if (out) j!!.etaSec() else o!!.etaSec()
            val dn = if (out) j!!.doneCount() else o!!.doneCount()
            val pct = if (total > 0) XP.pct(got, total) else if (st == "done") 100 else 0
            ring.spin = out && (st == "waiting" || st == "offering")
            ring.frac = if (total > 0) got.toFloat() / total else if (st == "done") 1f else 0f
            ring.big = if (ring.spin) "…" else "$pct%"
            ring.small = "$dn من ${names.size}"
            ring.color = when (st) { "done" -> OK; "failed", "cancelled", "rejected", "expired" -> BAD; else -> GOLD }
            ring.invalidate()
            spV.text = XP.fmtSpeed(if (st == "sending" || st == "accepted") sp else 0.0)
            gotV.text = XP.fmtBytes(got) + " / " + XP.fmtBytes(total)
            etaV.text = if (st == "sending" || st == "accepted") XP.fmtEta(eta) else "--:--"
            stat.text = when {
                out && st == "offering" -> "بيبعت الطلب…"
                out && st == "waiting" && j!!.v1 -> "جهاز بنسخة قديمة: كل ملف بيتسأل عليه لوحده"
                out && st == "waiting" && j!!.pos > 0 -> "في الطابور عند «$other» — قبلك ${j.pos}"
                out && st == "waiting" -> "مستني «$other» يقبل" + (if (j!!.left > 0) " — " + XP.fmtEta(j.left / 1000) else "")
                st == "done" -> "خلص ✓"
                st == "partial" -> "اتبعت جزء — " + XP.errAr(j!!.err.ifEmpty { j.fileErr.firstOrNull { it != null } ?: "" })
                st == "rejected" -> "«$other» رفض"
                st == "expired" -> "«$other» مردّش"
                st == "cancelled" -> if ((out && j!!.why == "receiver") || (!out && o!!.why == "sender")) "«$other» لغى النقل" else "اتلغى"
                st == "failed" -> "النقل اتقطع — " + (if (out) XP.errAr(j!!.err.ifEmpty { j.lastNet }) else XP.errAr(o!!.why))
                else -> ""
            }
            for ((k, bar, tvS) in rowsV) {
                val have = if (out) j!!.sent[k] else o!!.files[k].let { if (it.done) it.s else it.have }
                val ok = if (out) j!!.fileOk[k] else o!!.files[k].done
                val sz = sizes[k]
                bar.frac = if (sz > 0) have.toFloat() / sz else if (ok) 1f else 0f
                bar.color = if (ok) OK else GOLD
                val e = if (out) j!!.fileErr[k] else null
                tvS.text = when {
                    ok -> if (out) "اتبعت ✓" else "وصل ✓"
                    e != null -> XP.errAr(e)
                    have > 0 -> XP.fmtBytes(have) + " / " + XP.fmtBytes(sz)
                    else -> "مستني"
                }
                tvS.setTextColor(if (ok) OK else if (have > 0) GOLD else MUTED)
            }
            val ended = if (out) !j!!.active() else o!!.ended()
            if (ended && !endShown) {
                endShown = true
                btns.visibility = View.GONE
                endBox.addView(btn("تمام", true) { goPage(0) })
                if (!out || st == "done") endBox.addView(btn("📁  افتح فولدر المستلمة") { openRecvFolder() })
                if (out && st != "done" && st != "rejected") endBox.addView(btn("↻  جرّب تاني (هيكمّل من مكانه)") { retry(j!!.id) })
                endBox.addView(btn("🕘  السجل") { goPage(6) })
            }
        }
        live.add(upd); upd()
    }

    // ---------------- الاستقبال: طلب كامل الشاشة أو «جاهز» ----------------
    private fun buildReceive() {
        val a = Xfer.recv.asking()
        if (a != null) { askCard(a); return }
        Pf.asking()?.let { pfAskCard(it); return }
        root.addView(topBar("استقبال", { goPage(0) }))
        val ring = XRing(this); ring.layoutParams = lp(MP, dp(220)).apply { topMargin = dp(10) }
        ring.spin = true; ring.big = "⬇"; ring.small = "جاهز للاستقبال"; ring.color = OK
        root.addView(ring)
        root.addView(tv("الأجهزة التانية بتشوفك باسم", 13f, MUTED, center = true))
        root.addView(tv(Cfg.name, 22f, GOLD, true, true))
        val ips = Server.localIps()
        root.addView(tv(if (ips.isEmpty()) "الجهاز مش متوصل بالواي فاي" else "رقمك على الشبكة: " + ips.joinToString("  •  "), 13f, if (ips.isEmpty()) BAD else Color.WHITE, center = true))
        root.addView(tv("سيب الشاشة دي مفتوحة لو حابب، أو اقفلها — A2R Link بيستقبل في الخلفية وبيسألك قبل أي ملف.", 12.5f, MUTED, center = true))
        val list = Xfer.recv.snapshot().filter { !it.ended() }
        if (list.isNotEmpty()) root.addView(tv("دلوقتي", 14f, Color.WHITE, true).apply { setPadding(0, dp(10), 0, 0) })
        for (o in list) {
            if (o.state == "queued") root.addView(tv("⏳ «${o.from}» مستني دوره — ${Xfer.offerLine(o)}", 13f, MUTED))
            else root.addView(miniRow("⬇ من «${o.from}»", { o.got() to o.total }, { o.state }) { viewIn = o.id; viewJob = null; goPage(4) })
        }
        if (Build.VERSION.SDK_INT in 23..28 && !Perm.has(this, Manifest.permission.WRITE_EXTERNAL_STORAGE))
            root.addView(permBtn("اسمح بحفظ الملفات المستلمة") { requestPermissions(arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE), 9) })
        root.addView(btn("📁  افتح فولدر المستلمة") { openRecvFolder() })
        root.addView(btn("🕘  السجل") { goPage(6) })
    }

    private fun askCard(a: XIn) {
        if (a.id != lastAsk) { lastAsk = a.id; trustBox = false }
        val c = LinearLayout(this); c.orientation = LinearLayout.VERTICAL; c.gravity = Gravity.CENTER_HORIZONTAL
        c.background = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM, intArrayOf(0xFF2A2412.toInt(), BG)).apply { cornerRadius = dp(22).toFloat() }
        c.setPadding(dp(16), dp(18), dp(16), dp(16))
        c.addView(tv("طلب نقل ملفات", 15f, MUTED, true, true))
        c.addView(TextView(this).apply {
            text = a.from.trim().take(1).uppercase(Locale.ROOT); textSize = 34f; typeface = Typeface.DEFAULT_BOLD; gravity = Gravity.CENTER; setTextColor(0xFF1A1405.toInt())
            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(0xFFF5D27A.toInt()); setStroke(dp(4), GOLD) }
            layoutParams = LinearLayout.LayoutParams(dp(96), dp(96)).apply { topMargin = dp(14); bottomMargin = dp(10) }
        })
        c.addView(tv(a.from, 24f, Color.WHITE, true, true))
        c.addView(tv(a.ip + " • عايز يبعتلك" + (if (a.v1) " (نسخة قديمة)" else ""), 13f, MUTED, center = true))
        c.addView(tv(Xfer.offerLine(a), 26f, GOLD, true, true).apply { setPadding(0, dp(12), 0, dp(10)) })
        val fl = LinearLayout(this); fl.orientation = LinearLayout.VERTICAL; fl.background = rounded(SURF, 16, 1, 0x22FFFFFF); fl.setPadding(dp(12), dp(8), dp(12), dp(8))
        fl.layoutParams = lp(MP, WC)
        for (f in a.files.take(4)) {
            val r = LinearLayout(this); r.orientation = LinearLayout.HORIZONTAL; r.gravity = Gravity.CENTER_VERTICAL; r.setPadding(0, dp(4), 0, dp(4))
            r.addView(badge(f.n))
            r.addView(tv((if (f.r.isNotEmpty()) f.r + "/" else "") + f.n, 13.5f, Color.WHITE).apply { layoutParams = lp(0, WC, 1f); maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.MIDDLE })
            r.addView(tv(XP.fmtBytes(f.s), 12.5f, MUTED))
            fl.addView(r)
        }
        if (a.files.size > 4) fl.addView(tv("+ ${a.files.size - 4} كمان", 12.5f, MUTED, center = true))
        val dirs = a.files.map { it.r.substringBefore('/') }.filter { it.isNotEmpty() }.distinct()
        if (dirs.isNotEmpty()) fl.addView(tv("📁 هيتحفظ في Download/A2R/" + dirs.take(2).joinToString("، "), 12.5f, MUTED))
        c.addView(fl)
        if (a.fid.isNotEmpty() && !a.v1) {
            val cb = android.widget.CheckBox(this).apply {
                text = "اقبل دايمًا من الجهاز ده (من غير ما يسأل)"; setTextColor(Color.WHITE); textSize = 13.5f; isChecked = trustBox
                buttonTintList = android.content.res.ColorStateList.valueOf(GOLD)
                setOnCheckedChangeListener { _, b -> trustBox = b }
                layoutParams = lp(MP, WC).apply { topMargin = dp(8) }
            }
            c.addView(cb)
            c.addView(tv("مربوطة بالجهاز نفسه (رقمه الثابت + سر بيتعمل دلوقتي) — مش بالاسم. تقدر تلغيها من الإعدادات 🔒.", 11.5f, MUTED))
        }
        val row = LinearLayout(this); row.orientation = LinearLayout.HORIZONTAL; row.layoutParams = lp(MP, dp(62)).apply { topMargin = dp(12) }
        val rej = Button(this).apply {
            text = "رفض"; isAllCaps = false; textSize = 18f; typeface = Typeface.DEFAULT_BOLD; setTextColor(BAD)
            background = rounded(0xFF15181E.toInt(), 16, 2, BAD); layoutParams = lp(0, MP, 1f).apply { marginEnd = dp(5) }
            setOnClickListener { Xfer.recv.decide(a.id, false); Xfer.kick(); goPage(0) }
        }
        val acc = sendBtn("قبول") {
            Xfer.init(this@MainActivity)
            if (Build.VERSION.SDK_INT in 23..28 && !Perm.has(this@MainActivity, Manifest.permission.WRITE_EXTERNAL_STORAGE)) {
                requestPermissions(arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE), 9); toast("اسمح بحفظ الملفات الأول وبعدين اقبل"); return@sendBtn
            }
            ensureNotifPerm()
            Xfer.recv.decide(a.id, true, trustBox); Xfer.kick(); Xfer.fgSync()
            viewIn = a.id; viewJob = null; goPage(4)
        }
        acc.layoutParams = lp(0, MP, 1f).apply { marginStart = dp(5) }
        row.addView(rej); row.addView(acc); c.addView(row)
        val cd = tv("", 12.5f, MUTED, center = true); cd.setPadding(0, dp(8), 0, 0); c.addView(cd)
        val q = Xfer.recv.queuedCount()
        if (q > 0) c.addView(tv("وفيه $q طلب تاني مستني بعده", 12.5f, GOLD, center = true))
        root.addView(c)
        val upd = { cd.text = "بيترفض لوحده بعد " + XP.fmtEta(maxOf(0L, a.deadline() - System.currentTimeMillis()) / 1000) + " لو مردتش" }
        live.add(upd); upd()
    }

    // ---------------- PF1: طلب وصول الكمبيوتر لملفات التلفون ----------------
    /** يفتح إعدادات «السماح بالوصول لكل الملفات» للتطبيق ده (أندرويد 11+) */
    private fun openAllFilesSettings() {
        if (Build.VERSION.SDK_INT >= 30) {
            try { startActivity(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$packageName")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); return } catch (e: Exception) {}
            try { startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); return } catch (e: Exception) {}
        } else if (Build.VERSION.SDK_INT >= 23 && !Perm.has(this, Manifest.permission.READ_EXTERNAL_STORAGE)) {
            requestPermissions(arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE), 12); return
        }
        open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
    }

    private fun pfAskCard(a: Pf.Ask) {
        val c = LinearLayout(this); c.orientation = LinearLayout.VERTICAL; c.gravity = Gravity.CENTER_HORIZONTAL
        c.background = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM, intArrayOf(0xFF2A2412.toInt(), BG)).apply { cornerRadius = dp(22).toFloat() }
        c.setPadding(dp(16), dp(18), dp(16), dp(16))
        c.addView(tv("طلب وصول لملفات التلفون", 15f, MUTED, true, true))
        c.addView(TextView(this).apply {
            text = "PC"; textSize = 30f; typeface = Typeface.DEFAULT_BOLD; gravity = Gravity.CENTER; setTextColor(0xFF1A1405.toInt())
            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(0xFFD9D9D9.toInt()); setStroke(dp(4), GOLD) }
            layoutParams = LinearLayout.LayoutParams(dp(96), dp(96)).apply { topMargin = dp(14); bottomMargin = dp(10) }
        })
        c.addView(tv(a.name, 24f, Color.WHITE, true, true))
        c.addView(tv(a.ip + " • على نفس الشبكة", 13f, MUTED, center = true))
        c.addView(tv("الكمبيوتر عايز يوصل لملفات التلفون ويقراها", 20f, GOLD, true, true).apply { setPadding(0, dp(12), 0, dp(10)) })
        val fl = LinearLayout(this); fl.orientation = LinearLayout.VERTICAL; fl.background = rounded(SURF, 16, 1, 0x22FFFFFF); fl.setPadding(dp(12), dp(8), dp(12), dp(8))
        fl.layoutParams = lp(MP, WC)
        fl.addView(tv("قراية بس — يقدر يشوف الملفات وينزّلها على الكمبيوتر، ومش يقدر يمسح ولا يعدّل ولا يضيف حاجة. " +
            "الموافقة دي لوحدها ومش مربوطة بموافقة استقبال الملفات، وتقدر تلغيها في أي وقت من الإعدادات 🔒.", 13f, Color.WHITE))
        c.addView(fl)
        if (!Perm.allFiles(this)) {
            c.addView(tv("⚠ «السماح بالوصول لكل الملفات» مش مفعّل — الكمبيوتر هيشوف جزء من الملفات بس (اللي النظام سامح بيه).", 13f, GOLD, true).apply { setPadding(0, dp(10), 0, 0) })
            c.addView(permBtn("اسمح بالوصول لكل الملفات") { openAllFilesSettings() })
        }
        val row = LinearLayout(this); row.orientation = LinearLayout.HORIZONTAL; row.layoutParams = lp(MP, dp(62)).apply { topMargin = dp(12) }
        val rej = Button(this).apply {
            text = "رفض"; isAllCaps = false; textSize = 18f; typeface = Typeface.DEFAULT_BOLD; setTextColor(BAD)
            background = rounded(0xFF15181E.toInt(), 16, 2, BAD); layoutParams = lp(0, MP, 1f).apply { marginEnd = dp(5) }
            setOnClickListener { Pf.decide(this@MainActivity, a.id, false); toast("اترفض"); goPage(0) }
        }
        val acc = sendBtn("موافق دايمًا") {
            Pf.decide(this@MainActivity, a.id, true)
            toast("اتوافق ✓ — «${a.name}» يقدر يقرا ملفات التلفون")
            goPage(0)
        }
        acc.layoutParams = lp(0, MP, 1f).apply { marginStart = dp(5) }
        row.addView(rej); row.addView(acc); c.addView(row)
        val q = Pf.askingCount() - 1
        if (q > 0) c.addView(tv("وفيه $q طلب تاني مستني بعده", 12.5f, GOLD, center = true))
        root.addView(c)
    }

    // ---------------- السجل ----------------
    private class HGroup(val key: String, val items: List<JSONObject>) {
        val first get() = items[0]
        val t get() = items.maxOf { it.optLong("t") }
        val d get() = first.optString("d")
        val st get() = if (items.any { it.optString("st", "ok") != "ok" }) items.first { it.optString("st", "ok") != "ok" }.optString("st") else "ok"
        val size get() = items.fold(0L) { a, x -> a + x.optLong("s") }
        val count get() = items.fold(0) { a, x -> a + maxOf(1, x.optInt("c", 1)) }
        val okCount get() = items.count { it.optString("st", "ok") == "ok" }
    }
    private val HF = arrayOf("الكل", "وصلني", "بعته", "صور", "فيديو", "تطبيقات", "ملفات")

    private fun histGroups(f: Int): List<HGroup> {
        val a = Xfer.history()
        val map = LinkedHashMap<String, ArrayList<JSONObject>>()
        for (i in a.length() - 1 downTo 0) {
            val o = a.optJSONObject(i) ?: continue
            val k = Xfer.kindOf(o.optString("n"))
            val pass = when (f) { 1 -> o.optString("d") == "in"; 2 -> o.optString("d") == "out"; 3 -> k == "img"; 4 -> k == "vid"; 5 -> k == "app"; 6 -> k == "doc" || k == "aud"; else -> true }
            if (!pass) continue
            val g = o.optString("g").ifEmpty { "t" + o.optLong("t") + o.optString("n") }
            map.getOrPut(o.optString("d") + g) { ArrayList() }.add(o)
        }
        return map.map { HGroup(it.key, it.value) }.sortedByDescending { it.t }
    }

    private fun dayLabel(t: Long): String {
        val d0 = Pure.dayStart(System.currentTimeMillis())
        return when { t >= d0 -> "النهارده"; t >= d0 - DAY_MS -> "امبارح"; else -> android.text.format.DateFormat.format("EEEE dd/MM", t).toString() }
    }

    private fun histRow(g: HGroup): LinearLayout {
        val o = g.first
        val r = LinearLayout(this); r.orientation = LinearLayout.HORIZONTAL; r.gravity = Gravity.CENTER_VERTICAL
        r.background = rounded(SURF, 14, 1, 0x1FFFFFFF); r.setPadding(dp(10), dp(8), dp(4), dp(8)); r.layoutParams = lp(MP, WC).apply { topMargin = dp(6) }
        val failed = g.st != "ok"
        val many = g.count > 1
        r.addView(if (failed) TextView(this).apply { text = "!"; textSize = 18f; typeface = Typeface.DEFAULT_BOLD; setTextColor(Color.WHITE); gravity = Gravity.CENTER; background = rounded(0xFFC94A4A.toInt(), 12); layoutParams = lp(dp(44), dp(44)).apply { marginEnd = dp(10) } }
            else badge(o.optString("n"), cnt = g.count))
        val c = LinearLayout(this); c.orientation = LinearLayout.VERTICAL; c.layoutParams = lp(0, WC, 1f)
        val who = (if (g.d == "in") "من " else "لـ ") + o.optString("o")
        val title = if (many) { val k = g.items.map { Xfer.kindOf(it.optString("n")) }.distinct(); "${g.count} " + (if (k == listOf("img")) "صورة" else if (k == listOf("vid")) "فيديو" else "ملف") + " $who" } else o.optString("n") + " " + who
        c.addView(tv(title, 14f, Color.WHITE, true).apply { maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.MIDDLE })
        val stT = when (g.st) {
            "cancel" -> "اتلغى"
            "fail" -> "النقل اتقطع" + (if (o.optString("e").isNotEmpty()) " — " + XP.errAr(o.optString("e")) else " — جرّب تاني")
            "rej" -> if (o.optString("e").isNotEmpty()) XP.errAr(o.optString("e")) else "اترفض / مردّش"
            else -> ""
        }
        c.addView(tv((if (g.d == "in") "⬇ " else "⬆ ") + XP.fmtBytes(g.size) + " • " + android.text.format.DateFormat.format("HH:mm", g.t) + (if (stT.isNotEmpty()) " — $stT" else ""), 12f, if (failed) 0xFFFF9A9A.toInt() else MUTED))
        r.addView(c)
        r.addView(TextView(this).apply { text = "⋮"; textSize = 22f; setTextColor(MUTED); gravity = Gravity.CENTER; layoutParams = lp(dp(40), dp(44)); setOnClickListener { v -> histMenu(v, g) } })
        r.setOnClickListener {
            if (failed && g.d == "out") retry(g.items.first().optString("g"))
            else if (!many) { if (o.optString("u").isNotEmpty()) openFile(o.optString("u"), o.optString("n")) else toast("الملف ده اتبعت — مش محفوظ هنا") }
            else groupDialog(g)
        }
        return r
    }

    private fun groupDialog(g: HGroup) {
        val items = g.items.filter { it.optString("st", "ok") == "ok" }
        android.app.AlertDialog.Builder(this).setTitle("${items.size} ملف")
            .setItems(items.map { (if (it.optString("r").isNotEmpty()) it.optString("r") + "/" else "") + it.optString("n") + "  (" + XP.fmtBytes(it.optLong("s")) + ")" }.toTypedArray()) { _, w ->
                val it = items[w]; if (it.optString("u").isNotEmpty()) openFile(it.optString("u"), it.optString("n"))
            }.setNegativeButton("قفل", null).show()
    }

    private fun histMenu(anchor: View, g: HGroup) {
        val pm = android.widget.PopupMenu(this, anchor)
        val withUri = g.items.filter { it.optString("u").isNotEmpty() }
        if (withUri.isNotEmpty()) { pm.menu.add(0, 1, 0, if (withUri.size == 1) "فتح" else "الملفات"); pm.menu.add(0, 2, 0, "مشاركة") }
        if (g.st != "ok" && g.d == "out" && Xfer.retryData(g.items.first().optString("g")) != null) pm.menu.add(0, 3, 0, "جرّب تاني")
        pm.menu.add(0, 4, 0, "امسح من السجل")
        if (withUri.isNotEmpty() && g.d == "in") pm.menu.add(0, 5, 0, "امسح الملف" + (if (withUri.size > 1) "ات" else "") + " من الجهاز")
        pm.menu.add(0, 6, 0, "افتح الفولدر")
        pm.setOnMenuItemClickListener { mi ->
            when (mi.itemId) {
                1 -> if (withUri.size == 1) openFile(withUri[0].optString("u"), withUri[0].optString("n")) else groupDialog(g)
                2 -> shareUris(withUri)
                3 -> retry(g.items.first().optString("g"))
                4 -> { val set = g.items.map { it.optLong("t").toString() + it.optString("n") }.toSet(); Xfer.removeLog { set.contains(it.optLong("t").toString() + it.optString("n")) }; build() }
                5 -> android.app.AlertDialog.Builder(this).setMessage("تمسح ${withUri.size} ملف من Download/A2R؟ المسح نهائي.").setPositiveButton("امسح") { _, _ ->
                        var n = 0
                        for (it in withUri) try { val u = Uri.parse(it.optString("u")); if (u.scheme == "file") { if (File(u.path ?: "").delete()) n++ } else if (contentResolver.delete(u, null, null) > 0) n++ } catch (e: Exception) {}
                        val set = g.items.map { it.optLong("t").toString() + it.optString("n") }.toSet(); Xfer.removeLog { set.contains(it.optLong("t").toString() + it.optString("n")) }
                        toast("اتمسح $n"); build()
                    }.setNegativeButton("لا", null).show()
                6 -> openRecvFolder()
            }
            true
        }
        pm.show()
    }

    private fun shareUris(items: List<JSONObject>) {
        val uris = ArrayList(items.map { Uri.parse(it.optString("u")) })
        val i = if (uris.size == 1) Intent(Intent.ACTION_SEND).apply { type = Xfer.mimeOf(items[0].optString("n")); putExtra(Intent.EXTRA_STREAM, uris[0]) }
            else Intent(Intent.ACTION_SEND_MULTIPLE).apply { type = "*/*"; putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris) }
        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        try { startActivity(Intent.createChooser(i, "شارك بـ…")) } catch (e: Exception) { toast("مفيش تطبيق للمشاركة") }
    }

    private fun buildHistory() {
        val fb = tv("📁 المستلمة", 13f, GOLD, true); fb.setPadding(dp(8), dp(6), dp(8), dp(6)); fb.setOnClickListener { openRecvFolder() }
        root.addView(topBar("السجل", { goPage(0) }, fb))
        val chips = LinearLayout(this); chips.orientation = LinearLayout.HORIZONTAL
        for ((k, t) in HF.withIndex()) chips.addView(chip(t, k == histFilter) { histFilter = k; build() })
        val hs = android.widget.HorizontalScrollView(this); hs.isHorizontalScrollBarEnabled = false; hs.addView(chips); hs.setPadding(0, dp(6), 0, dp(4))
        root.addView(hs)
        val gs = histGroups(histFilter)
        if (gs.isEmpty()) root.addView(tv("مفيش حاجة هنا لسه", 14f, MUTED, center = true).apply { setPadding(0, dp(30), 0, 0) })
        var lastDay = ""
        for (g in gs.take(150)) {
            val dl = dayLabel(g.t)
            if (dl != lastDay) { lastDay = dl; root.addView(tv(dl, 13.5f, MUTED, true).apply { setPadding(0, dp(12), 0, dp(2)) }) }
            root.addView(histRow(g))
        }
        root.addView(tv("⋮ = فتح • مشاركة • امسح • افتح الفولدر — السجل بيحتفظ بآخر ${Xfer.LOG_MAX} ملف", 12f, MUTED, center = true).apply { setPadding(0, dp(10), 0, 0) })
    }

    /** «المستلمة» جوه البرنامج: نفس فولدر الوصول الحقيقي Download/A2R وملفاته، بنفس شكل البرنامج.
     *  (فتح فولدر من برّه كان بيودّي لشاشة تنزيلات النظام على أندرويد القديم وتبان فاضية
     *  رغم إن الملف وصل واتحفظ، لأن الحفظ مباشرة في Download/A2R مش عن طريق التنزيلات.) */
    private fun openRecvFolder() { goPage(7) }

    private class RecvFile(val name: String, val rel: String, val size: Long, val at: Long, val uri: String)

    /** ملفات فولدر الوصول الحقيقي: قراية مباشرة للفولدر (أندرويد القديم) + MediaStore Download/A2R
     *  (أندرويد 10+) + سجل الوصول كاحتياطي، من غير تكرار. الأحدث الأول. */
    private fun listRecvFiles(): List<RecvFile> {
        val map = LinkedHashMap<String, RecvFile>()
        fun put(f: RecvFile) {
            val k = (f.rel + "/" + f.name).lowercase(Locale.ROOT)
            val old = map[k]
            if (old == null || (old.uri.startsWith("file:") && f.uri.startsWith("content:"))) map[k] = f
        }
        try {
            val base = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "A2R")
            if (base.isDirectory) {
                val stack = ArrayDeque<Pair<File, String>>(); stack.add(base to "")
                var n = 0
                while (stack.isNotEmpty() && n < 2000) {
                    val (d, rel) = stack.removeFirst()
                    val kids = try { d.listFiles() } catch (e: Exception) { null } ?: continue
                    for (k in kids) {
                        if (k.isDirectory) { if (rel.count { it == '/' } < 7) stack.add(k to if (rel.isEmpty()) k.name else rel + "/" + k.name) }
                        else if (k.isFile) { n++; put(RecvFile(k.name, rel, k.length(), k.lastModified(), Uri.fromFile(k).toString())) }
                    }
                }
            }
        } catch (e: Exception) {}
        if (Build.VERSION.SDK_INT >= 29) try {
            val cols = arrayOf(MediaStore.MediaColumns._ID, MediaStore.MediaColumns.DISPLAY_NAME, MediaStore.MediaColumns.SIZE,
                MediaStore.MediaColumns.DATE_MODIFIED, MediaStore.MediaColumns.RELATIVE_PATH)
            contentResolver.query(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cols,
                MediaStore.MediaColumns.RELATIVE_PATH + " LIKE ?", arrayOf("Download/A2R%"), null)?.use { q ->
                while (q.moveToNext()) {
                    val rp = q.getString(4) ?: continue
                    if (rp != "Download/A2R/" && !rp.startsWith("Download/A2R/")) continue
                    val nm = q.getString(1) ?: continue
                    val rel = rp.removePrefix("Download/A2R").trim('/')
                    val u = android.content.ContentUris.withAppendedId(MediaStore.Downloads.EXTERNAL_CONTENT_URI, q.getLong(0))
                    put(RecvFile(nm, rel, q.getLong(2), q.getLong(3) * 1000, u.toString()))
                }
            }
        } catch (e: Exception) {}
        try {
            val a = Xfer.history()
            for (i in 0 until a.length()) {
                val o = a.optJSONObject(i) ?: continue
                if (o.optString("d") != "in" || o.optString("st", "ok") != "ok") continue
                val u = o.optString("u"); val nm = o.optString("n")
                if (u.isEmpty() || nm.isEmpty()) continue
                if (u.startsWith("file:") && !File(Uri.parse(u).path ?: "").exists()) continue
                put(RecvFile(nm, o.optString("r"), o.optLong("s"), o.optLong("t"), u))
            }
        } catch (e: Exception) {}
        return map.values.sortedByDescending { it.at }
    }

    private fun buildRecvFolder() {
        root.addView(topBar("📁 المستلمة", { goPage(0) }))
        root.addView(tv("فولدر الوصول الحقيقي: Download/A2R — اللي يوصل بيبان هنا على طول، ودوس على الملف علشان تفتحه.", 12.5f, MUTED))
        val box = LinearLayout(this); box.orientation = LinearLayout.VERTICAL; root.addView(box)
        box.addView(tv("بيقرا الفولدر…", 13f, MUTED, center = true).apply { setPadding(0, dp(24), 0, 0) })
        root.addView(btn("افتح في مدير ملفات التلفون") { openRecvFolderExternal() })
        Thread {
            val files = listRecvFiles()
            runOnUiThread {
                if (page != 7) return@runOnUiThread
                box.removeAllViews()
                if (files.isEmpty()) box.addView(tv("الفولدر فاضي لسه — أول ما يوصلك ملف هيبان هنا.", 14f, MUTED, center = true).apply { setPadding(0, dp(30), 0, 0) })
                for (f in files.take(300)) box.addView(recvRow(f))
                if (files.size > 300) box.addView(tv("+ ${files.size - 300} ملف كمان في الفولدر", 12.5f, MUTED, center = true).apply { setPadding(0, dp(10), 0, 0) })
            }
        }.start()
    }

    private fun recvRow(f: RecvFile): LinearLayout {
        val r = LinearLayout(this); r.orientation = LinearLayout.HORIZONTAL; r.gravity = Gravity.CENTER_VERTICAL
        r.background = rounded(SURF, 14, 1, 0x1FFFFFFF); r.setPadding(dp(10), dp(8), dp(4), dp(8)); r.layoutParams = lp(MP, WC).apply { topMargin = dp(6) }
        r.addView(badge(f.name))
        val c = LinearLayout(this); c.orientation = LinearLayout.VERTICAL; c.layoutParams = lp(0, WC, 1f)
        c.addView(tv((if (f.rel.isNotEmpty()) f.rel + "/" else "") + f.name, 14f, Color.WHITE, true).apply { maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.MIDDLE })
        c.addView(tv("⬇ " + XP.fmtBytes(f.size) + " • " + android.text.format.DateFormat.format("dd/MM HH:mm", f.at), 12f, MUTED))
        r.addView(c)
        r.addView(TextView(this).apply {
            text = "⋮"; textSize = 22f; setTextColor(MUTED); gravity = Gravity.CENTER; layoutParams = lp(dp(40), dp(44))
            setOnClickListener { v ->
                val pm = android.widget.PopupMenu(this@MainActivity, v)
                pm.menu.add(0, 1, 0, "فتح"); pm.menu.add(0, 2, 0, "مشاركة"); pm.menu.add(0, 3, 0, "امسح الملف من الجهاز")
                pm.setOnMenuItemClickListener { mi ->
                    when (mi.itemId) {
                        1 -> openFile(f.uri, f.name)
                        2 -> {
                            val i = Intent(Intent.ACTION_SEND).apply { type = Xfer.mimeOf(f.name); putExtra(Intent.EXTRA_STREAM, Uri.parse(f.uri)); addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION) }
                            try { startActivity(Intent.createChooser(i, "شارك بـ…")) } catch (e: Exception) { toast("مفيش تطبيق للمشاركة") }
                        }
                        3 -> android.app.AlertDialog.Builder(this@MainActivity).setMessage("تمسح «${f.name}» من Download/A2R؟ المسح نهائي.")
                            .setPositiveButton("امسح") { _, _ ->
                                var ok = false
                                try { val u = Uri.parse(f.uri); ok = if (u.scheme == "file") File(u.path ?: "").delete() else contentResolver.delete(u, null, null) > 0 } catch (e: Exception) {}
                                toast(if (ok) "اتمسح" else "معرفتش أمسحه"); build()
                            }.setNegativeButton("لا", null).show()
                    }
                    true
                }
                pm.show()
            }
        })
        r.setOnClickListener { openFile(f.uri, f.name) }
        return r
    }

    private fun openRecvFolderExternal() {
        val tries = ArrayList<Intent>()
        if (Build.VERSION.SDK_INT >= 26) {
            val u = Uri.parse("content://com.android.externalstorage.documents/document/primary%3ADownload%2FA2R")
            tries.add(Intent(Intent.ACTION_VIEW).apply { setDataAndType(u, "vnd.android.document/directory"); addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION) })
            tries.add(Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply { putExtra(android.provider.DocumentsContract.EXTRA_INITIAL_URI, u) })
        }
        // أندرويد القديم: مدير الملفات على الفولدر نفسه قبل شاشة التنزيلات (اللي بتبان فاضية)
        if (Build.VERSION.SDK_INT < 24) {
            val d = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "A2R"); d.mkdirs()
            tries.add(Intent(Intent.ACTION_VIEW).apply { setDataAndType(Uri.fromFile(d), "resource/folder") })
        }
        tries.add(Intent(android.app.DownloadManager.ACTION_VIEW_DOWNLOADS))
        for (i in tries) { try { if (i.action == Intent.ACTION_OPEN_DOCUMENT_TREE) startActivityForResult(i, 80) else startActivity(i); return } catch (e: Exception) {} }
        toast("الملفات في Download/A2R — افتحها من مدير الملفات")
    }

    // ---------------- الإعدادات: الأجهزة اللي بتقبل منها على طول ----------------
    private fun trustedCard() {
        val tc = card()
        tc.addView(tv("الأجهزة اللي بتقبل منها على طول", 15f, Color.WHITE, true))
        val t = Xfer.trusted()
        if (t.length() == 0) tc.addView(tv("مفيش. لما يوصلك طلب ملفات علّم «اقبل دايمًا من الجهاز ده» علشان الجهاز ده يبعت من غير ما يسأل.", 12.5f, MUTED))
        for (k in t.keys().asSequence().toList()) {
            val e = t.optJSONObject(k) ?: continue
            val r = LinearLayout(this); r.orientation = LinearLayout.HORIZONTAL; r.gravity = Gravity.CENTER_VERTICAL; r.setPadding(0, dp(6), 0, dp(6))
            r.addView(tv("✓ " + e.optString("n", "جهاز") + "\n" + "من " + android.text.format.DateFormat.format("dd/MM/yyyy", e.optLong("at")), 13.5f, OK).apply { layoutParams = lp(0, WC, 1f) })
            val b = btn("شيل") { Prot.touch(); Xfer.revoke(k); toast("اتشال — هيسأل تاني"); build() }
            b.layoutParams = lp(WC, WC)
            r.addView(b); tc.addView(r)
        }
        tc.addView(tv("الثقة مربوطة برقم الجهاز الثابت + سر اتعمل وقت أول قبول — لو حد سمّى جهازه بنفس الاسم أو أخد نفس الـ IP هيتسأل عادي.", 12f, MUTED))
        root.addView(tc)
    }

    // ---------------- PF1: الإعدادات — الكمبيوترات الموافق لها تقرا ملفات التلفون ----------------
    private fun pfCard() {
        val pc = card()
        pc.addView(tv("الكمبيوتر يوصل لملفات التلفون", 15f, Color.WHITE, true))
        pc.addView(tv("كمبيوتر موافق له يقدر يقرا ملفات التلفون وينزّلها على نفس الشبكة — قراية بس، من غير مسح ولا تعديل. " +
            "دي موافقة لوحدها، غير موافقة استقبال الملفات اللي فوق.", 12.5f, MUTED))
        val t = Pf.trust()
        if (t.length() == 0) pc.addView(tv("مفيش كمبيوتر موافق له. لما الكمبيوتر يطلب، هيظهرلك طلب موافقة في Link.", 12.5f, MUTED))
        for (k in t.keys().asSequence().toList()) {
            val e = t.optJSONObject(k) ?: continue
            val r = LinearLayout(this); r.orientation = LinearLayout.HORIZONTAL; r.gravity = Gravity.CENTER_VERTICAL; r.setPadding(0, dp(6), 0, dp(6))
            r.addView(tv("✓ " + e.optString("n", "كمبيوتر") + "\n" + "من " + android.text.format.DateFormat.format("dd/MM/yyyy", e.optLong("at")), 13.5f, OK).apply { layoutParams = lp(0, WC, 1f) })
            val b = btn("شيل") { Prot.touch(); Pf.revoke(k); toast("اتشال — الكمبيوتر هيسأل تاني"); build() }
            b.layoutParams = lp(WC, WC)
            r.addView(b); pc.addView(r)
        }
        if (Perm.allFiles(this)) pc.addView(tv("✓ «السماح بالوصول لكل الملفات» مفعّل — الكمبيوتر الموافق له يشوف كل الملفات.", 12.5f, OK))
        else {
            pc.addView(tv("⚠ «السماح بالوصول لكل الملفات» مش مفعّل — الكمبيوتر هيشوف جزء من الملفات بس (اللي النظام سامح بيه).", 12.5f, GOLD, true))
            pc.addView(permBtn("اسمح بالوصول لكل الملفات") { Prot.touch(); openAllFilesSettings() })
        }
        root.addView(pc)
    }

    // ---------------- نتايج الاختيار ----------------
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 80) { // إذن الـVPN المحلي
            speedAsking = false
            if (resultCode == RESULT_OK) { Speed.kick(this); toast("تحديد السرعة بيشتغل ✓") }
            else { toast("من غير موافقة الـVPN تحديد السرعة مش هيشتغل — الطلب محفوظ"); Speed.notifyAsk(this) }
            build(); return
        }
        if (resultCode != RESULT_OK || data == null) return
        if (requestCode == 79) { data.data?.let { addTree(it) }; return }
        if (requestCode != 77) return
        val uris = ArrayList<Uri>()
        val cd = data.clipData
        if (cd != null) for (k in 0 until cd.itemCount) cd.getItemAt(k)?.uri?.let { if (it !in uris) uris.add(it) }
        data.data?.let { if (it !in uris) uris.add(it) }
        if (uris.isEmpty()) return
        if (page != 2) { sel.clear(); page = 2; showPick() }
        addUris(uris)
    }

    // 1.5.3: فتح الملف المستلم بأي تطبيق يختاره (قايمة النظام)، مش تطبيق واحد متثبت
    private fun openFile(uri: String, name: String) {
        val v = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(Uri.parse(uri), Xfer.mimeOf(name))
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        try {
            startActivity(Intent.createChooser(v, "افتح «$name» بـ…").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (e: Exception) { toast("مفيش تطبيق يفتح النوع ده — الملف في Download/A2R") }
    }

    private fun toast(t: String) = Toast.makeText(this, t, Toast.LENGTH_SHORT).show()

    override fun onRequestPermissionsResult(rc: Int, p: Array<out String>, g: IntArray) { upd?.onPerm(); build() }
}

/* A2R-ASSETS-BEGIN sha256=5f35190c72cd111a156688ede6002f8237aba9be97bacdab3d87861a5e296503 bytes=290731
   (الأيقونة وإعدادات تسهيل الاستخدام — ملف build.yml بيفكّهم وقت البناء. متعدّلش السطور دي)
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
GE8VTn6+yLwQYD8tvxFOrvRYBTnJMoXxzdWfV6ooEyWUYcPn432nClbMrtLz+Z/nuYqV5TYjku+0Z5bmVC2Xgn2qEi04R303lKTFKKRcaV3WPN5+vOy8NTs9
mPWwYdbLw+p4Lg/Son5ql+shkxpZ3tDcqdLd5n9zxjZTjZuGMD89XA/LqaM6pxfPb9wNekJmxC0LmTEl873y3Gzj0HF/iuwdCX8/vt+pNflfwBv5Tnb5VPpz
m28GvJUH2bFN5+scZjrLG8aPMYcYCAQCBf8PkjdayloLuCIAAAAASUVORK5CYIJQSwMEFAAAAAAAAAAhXGfFtAAOeQAADnkAAC0AAAByZXMvbWlwbWFwLXh4
eGhkcGkvaWNfbGF1bmNoZXJfZm9yZWdyb3VuZC5wbmeJUE5HDQoaCgAAAA1JSERSAAABsAAAAbAIBgAAAMhOMCoAAHjVSURBVHic7d13gCRF3T7wp6o6TJ7N
l++4O44cBAQBRQwoYg6vr6iYffU1vepPxdcsijm/Kpgwv6KvWTCjiCTJORxc4HLcMLlTVf3+mLAzvd0zs3dH2v1+sJ3ZuZmempndeqZCVwOEEEIIIYQQQggh
hBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQggh
hBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQggh
hBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQggh
hBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQggh
hBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQggh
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
AAAAAAAAAIABKBEAAHJlcy9taXBtYXAtaGRwaS9pY19sYXVuY2hlci5wbmdQSwECFAMUAAAAAAAAACFc/eDQsRgiAAAYIgAAKgAAAAAAAAAAAAAAgAHAKgAA
cmVzL21pcG1hcC1oZHBpL2ljX2xhdW5jaGVyX2JhY2tncm91bmQucG5nUEsBAhQDFAAAAAAAAAAhXOtyz98IIwAACCMAACoAAAAAAAAAAAAAAIABIE0AAHJl
cy9taXBtYXAtaGRwaS9pY19sYXVuY2hlcl9mb3JlZ3JvdW5kLnBuZ1BLAQIUAxQAAAAAAAAAIVwUGTf5kBsAAJAbAAAlAAAAAAAAAAAAAACAAXBwAAByZXMv
bWlwbWFwLWhkcGkvaWNfbGF1bmNoZXJfcm91bmQucG5nUEsBAhQDFAAAAAAAAAAhXDTenQEBDgAAAQ4AAB8AAAAAAAAAAAAAAIABQ4wAAHJlcy9taXBtYXAt
bWRwaS9pY19sYXVuY2hlci5wbmdQSwECFAMUAAAAAAAAACFcaXKcW0ITAABCEwAAKgAAAAAAAAAAAAAAgAGBmgAAcmVzL21pcG1hcC1tZHBpL2ljX2xhdW5j
aGVyX2JhY2tncm91bmQucG5nUEsBAhQDFAAAAAAAAAAhXGT1hvS6EwAAuhMAACoAAAAAAAAAAAAAAIABC64AAHJlcy9taXBtYXAtbWRwaS9pY19sYXVuY2hl
cl9mb3JlZ3JvdW5kLnBuZ1BLAQIUAxQAAAAAAAAAIVzi8eaisw8AALMPAAAlAAAAAAAAAAAAAACAAQ3CAAByZXMvbWlwbWFwLW1kcGkvaWNfbGF1bmNoZXJf
cm91bmQucG5nUEsBAhQDFAAAAAAAAAAhXKxBfDteJwAAXicAACAAAAAAAAAAAAAAAIABA9IAAHJlcy9taXBtYXAteGhkcGkvaWNfbGF1bmNoZXIucG5nUEsB
AhQDFAAAAAAAAAAhXBiQ2iDrMAAA6zAAACsAAAAAAAAAAAAAAIABn/kAAHJlcy9taXBtYXAteGhkcGkvaWNfbGF1bmNoZXJfYmFja2dyb3VuZC5wbmdQSwEC
FAMUAAAAAAAAACFcDsVD4bYzAAC2MwAAKwAAAAAAAAAAAAAAgAHTKgEAcmVzL21pcG1hcC14aGRwaS9pY19sYXVuY2hlcl9mb3JlZ3JvdW5kLnBuZ1BLAQIU
AxQAAAAAAAAAIVylAnlvuykAALspAAAmAAAAAAAAAAAAAACAAdJeAQByZXMvbWlwbWFwLXhoZHBpL2ljX2xhdW5jaGVyX3JvdW5kLnBuZ1BLAQIUAxQAAAAA
AAAAIVySzU/5+EUAAPhFAAAhAAAAAAAAAAAAAACAAdGIAQByZXMvbWlwbWFwLXh4aGRwaS9pY19sYXVuY2hlci5wbmdQSwECFAMUAAAAAAAAACFcJ0Q8rm5G
AABuRgAALAAAAAAAAAAAAAAAgAEIzwEAcmVzL21pcG1hcC14eGhkcGkvaWNfbGF1bmNoZXJfYmFja2dyb3VuZC5wbmdQSwECFAMUAAAAAAAAACFcCsOdEnZc
AAB2XAAALAAAAAAAAAAAAAAAgAHAFQIAcmVzL21pcG1hcC14eGhkcGkvaWNfbGF1bmNoZXJfZm9yZWdyb3VuZC5wbmdQSwECFAMUAAAAAAAAACFcqKg/dUdJ
AABHSQAAJwAAAAAAAAAAAAAAgAGAcgIAcmVzL21pcG1hcC14eGhkcGkvaWNfbGF1bmNoZXJfcm91bmQucG5nUEsBAhQDFAAAAAAAAAAhXMVds1EPZwAAD2cA
ACIAAAAAAAAAAAAAAIABDLwCAHJlcy9taXBtYXAteHh4aGRwaS9pY19sYXVuY2hlci5wbmdQSwECFAMUAAAAAAAAACFcuxQrxjVaAAA1WgAALQAAAAAAAAAA
AAAAgAFbIwMAcmVzL21pcG1hcC14eHhoZHBpL2ljX2xhdW5jaGVyX2JhY2tncm91bmQucG5nUEsBAhQDFAAAAAAAAAAhXGfFtAAOeQAADnkAAC0AAAAAAAAA
AAAAAIAB230DAHJlcy9taXBtYXAteHh4aGRwaS9pY19sYXVuY2hlcl9mb3JlZ3JvdW5kLnBuZ1BLAQIUAxQAAAAAAAAAIVwy2ohvLWwAAC1sAAAoAAAAAAAA
AAAAAACAATT3AwByZXMvbWlwbWFwLXh4eGhkcGkvaWNfbGF1bmNoZXJfcm91bmQucG5nUEsBAhQDFAAAAAgAAAAhXPd5QVl9AQAAcgIAABYAAAAAAAAAAAAA
AIABp2MEAHJlcy92YWx1ZXMvc3RyaW5ncy54bWxQSwECFAMUAAAACAAAACFc3MmdTuMBAABVBAAAGAAAAAAAAAAAAAAAgAFYZQQAcmVzL3htbC9zaXRlX3Nl
cnZpY2UueG1sUEsFBgAAAAAZABkAJAgAAHFnBAAAAA==
A2R-ASSETS-END */
