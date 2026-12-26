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

    // رابط أو دومين مكتوب جوه نص أطول (عنوان نافذة، وصف رابط، نص حدث):
    // https://m.youtube.com/watch أو www.youtube.com›watch أو (youtube.com)
    private val LINK_RE = Regex("""(?i)(?:https?://)?(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:[a-z]{2,63})(?::\d{1,5})?(?:/[^\s<>"'()\[\]{}]*)?""")

    /** دومين محظور مكتوب صراحة كرابط جوه النص ده؟ بيرجّع الموقع نفسه أو null.
     *  كلمة «يوتيوب» لوحدها من غير دومين ما بتتحسبش. للحظر بس. */
    fun blockedDomainInText(text: String?, domains: Collection<String>): String? {
        if (text.isNullOrEmpty() || domains.isEmpty() || text.length > 2000) return null
        for (m in LINK_RE.findAll(text)) {
            val cand = m.value.trimEnd('.', ',', ';', ':', '!', '?', '،')
            val r = parseAddress(cand) ?: continue
            if (hostBlocked(r.first, domains)) return r.first
        }
        return null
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
    // ---- تشخيص الحظر (بيبان في كارت الحظر، من غير أي بيانات شخصية:
    // أسماء حزم وحالة شريط العنوان وعدّادات بس — مفيش نص صفحة ولا رابط كامل) ----
    private var diagEvents = 0L
    private var diagPolls = 0L
    private var diagLastEvPkg = ""
    private var diagLastEvAt = 0L
    private var diagLastBrowser = ""
    private var diagLastBrowserAt = 0L
    private var diagUrlState = ""     // ok / empty / nothost / missing
    private var diagRootPkg = ""
    private var diagWindows = ""
    private var diagTreeNodes = -1
    private var diagErr = ""
    private var diagSvc = ""
    private var diagSavedAt = 0L
    private var diagSavedKey = ""

    private fun diagSave(force: Boolean = false) {
        val now = System.currentTimeMillis()
        val key = "$diagLastBrowser|$diagUrlState|$diagRootPkg|$diagWindows|$diagErr|$diagSvc"
        if (!force && key == diagSavedKey && now - diagSavedAt < 15_000) return
        diagSavedKey = key; diagSavedAt = now
        try {
            Cfg.p.edit()
                .putLong("diag_events", diagEvents).putLong("diag_polls", diagPolls)
                .putString("diag_ev_pkg", diagLastEvPkg).putLong("diag_ev_at", diagLastEvAt)
                .putString("diag_browser", diagLastBrowser).putLong("diag_browser_at", diagLastBrowserAt)
                .putString("diag_url", diagUrlState).putString("diag_root", diagRootPkg)
                .putString("diag_windows", diagWindows).putInt("diag_tree", diagTreeNodes)
                .putString("diag_err", diagErr).putString("diag_svc", diagSvc)
                .apply()
        } catch (x: Exception) {}
    }

    private fun diagNoteBrowser(pkg: String, urlState: String, now: Long) {
        // في نفس جولة الفحص: نافذة قايمة من غير شريط عنوان ما تمسحش «اتقرا» بتاعة النافذة الأساسية
        if (now == diagLastBrowserAt && diagUrlState == "ok" && urlState != "ok") return
        diagLastBrowser = pkg; diagLastBrowserAt = now; diagUrlState = urlState
    }

    private val poll = object : Runnable {
        override fun run() {
            try {
                beat()
                diagPolls++
                if (Rules.sites.isNotEmpty() || Rules.apps.isNotEmpty()) pollCheck()
                diagSave()
            } catch (x: Throwable) {
                // غلطة واحدة (حتى Error على أندرويد قديم) ما تموّتش الفحص الدوري للأبد
                diagErr = x.javaClass.simpleName + "|" + System.currentTimeMillis()
                try { diagSave(true) } catch (y: Throwable) {}
            } finally {
                h.postDelayed(this, 1200)
            }
        }
    }
    private fun beat() {
        val now = System.currentTimeMillis()
        if (now - lastBeat < 10_000) return
        lastBeat = now
        try { Cfg.p.edit().putLong("acc_seen", now).apply() } catch (x: Exception) {}
    }

    /** عنوان النافذة لو النظام بيدهولنا (أندرويد 5.1 ما فيهوش أصلًا — بانعكاس آمن،
     *  والعنوان نفسه ما بيتخزّنش، بنشوف بس فيه دومين محظور مكتوب كرابط ولا لا) */
    private fun windowTitleBlocked(w: android.view.accessibility.AccessibilityWindowInfo): String? {
        if (Rules.sites.isEmpty()) return null
        val t = try {
            w.javaClass.getMethod("getTitle").invoke(w)?.toString()
        } catch (x: Throwable) { null }
        return Pure.blockedDomainInText(t, Rules.sites)
    }

    /** أندرويد قديم ومتصفحات قديمة (كروم على 5.1 بالذات) ممكن ما تبعتش أحداث محتوى
     *  بعد تحميل الصفحة، فبنفحص دوريًا كل النوافذ مش النشطة بس: النافذة النشطة ممكن
     *  تبقى الكيبورد أو قايمة أو نافذة نظام وشريط العنوان في نافذة المتصفح وراها،
     *  وكروم ممكن يبقى له أكتر من نافذة وأول واحدة مش هي اللي فيها شريط العنوان. */
    private fun pollCheck() {
        val now = System.currentTimeMillis()
        val roots = ArrayList<Pair<String, AccessibilityNodeInfo>>()
        val seenPkgs = LinkedHashSet<String>()
        var activePkg: String? = null
        val active = try { rootInActiveWindow } catch (x: Throwable) { null }
        if (active != null) {
            activePkg = active.packageName?.toString()
            if (activePkg != null) { roots.add(Pair(activePkg, active)); seenPkgs.add(activePkg) }
            else @Suppress("DEPRECATION") try { active.recycle() } catch (x: Exception) {}
        }
        diagRootPkg = activePkg ?: ""
        val winPkgs = ArrayList<String>()
        try {
            for (w in windows) {
                val wr = try { w.root } catch (x: Throwable) { null }
                val wp = wr?.packageName?.toString()
                if (wp != null) winPkgs.add(wp)
                // عنوان نافذة فيه دومين محظور كرابط (متصفحات بتحط الرابط عنوانًا)
                val tb = windowTitleBlocked(w)
                if (tb != null && wp != null && wp in Browsers.IDS) {
                    diagNoteBrowser(wp, "ok", now)
                    if (wr != null) @Suppress("DEPRECATION") try { wr.recycle() } catch (x: Exception) {}
                    for ((_, r0) in roots) @Suppress("DEPRECATION") try { r0.recycle() } catch (x: Exception) {}
                    diagWindows = winPkgs.distinct().joinToString(",")
                    blockSite(wp, tb, now); return
                }
                if (wr == null || wp == null) {
                    if (wr != null) @Suppress("DEPRECATION") try { wr.recycle() } catch (x: Exception) {}
                    continue
                }
                // نافذة تانية لنفس المتصفح ممكن هي اللي فيها شريط العنوان: بنفحص الكل
                if (wp in Browsers.IDS || wp in Pure.YT_PKGS || wp in Rules.apps || wp !in seenPkgs) {
                    roots.add(Pair(wp, wr)); seenPkgs.add(wp)
                } else @Suppress("DEPRECATION") try { wr.recycle() } catch (x: Exception) {}
            }
        } catch (x: Throwable) {
            diagErr = x.javaClass.simpleName + "|" + now
        }
        diagWindows = winPkgs.distinct().joinToString(",")
        try {
            for ((pkg, root) in roots) {
                if (pkg in Pure.YT_PKGS && Pure.youtubeAppBlocked(Rules.sites)) {
                    if (!cool("ytapp:$pkg", now, 800)) { performGlobalAction(GLOBAL_ACTION_HOME); say("يوتيوب مقفول من A2R Home") }
                    return
                }
                if (pkg in Rules.apps && Pure.pkgOk(pkg, launchers)) {
                    if (!cool("app:$pkg", now, 800)) { performGlobalAction(GLOBAL_ACTION_HOME); say("التطبيق ده مقفول من A2R Home") }
                    return
                }
                if (pkg in Browsers.IDS) {
                    val (t, state) = Browsers.readAddressDiag(root, pkg)
                    diagNoteBrowser(pkg, state, now)
                    val r = if (t == null) null else Pure.parseAddress(t)
                    if (r != null) {
                        try { Cfg.p.edit().putString("last_seen_host", r.first + "|" + now).apply() } catch (x: Exception) {}
                        if (Pure.hostBlocked(r.first, Rules.sites)) { blockSite(pkg, r.first, now); return }
                        continue // شريط العنوان اتقرا ومش محظور: ما ندوّرش في نص الصفحة (بحث جوجل عن يوتيوب ما يتقفلش)
                    }
                    // شريط عنوان كروم القديم ممكن يختفي من الشجرة أو يبقى فاضي والصفحة مفتوحة:
                    // بندوّر في شجرة النافذة على دومين محظور صريح مكتوب كرابط ونقفله.
                    val (deep, nodes) = Browsers.blockedHostInTreeDiag(root, Rules.sites)
                    diagTreeNodes = nodes
                    if (deep != null) { blockSite(pkg, deep, now); return }
                } else if (Rules.sites.isNotEmpty() && pkg !in Pure.NEVER_APPS && pkg !in launchers && pkg != packageName) {
                    val t = Browsers.strictAddress(root) ?: continue
                    val r = Pure.parseAddress(t) ?: continue
                    if (Pure.hostBlocked(r.first, Rules.sites)) { blockSite(pkg, r.first, now); return }
                }
            }
        } finally {
            for ((_, r0) in roots) @Suppress("DEPRECATION") try { r0.recycle() } catch (x: Exception) {}
        }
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
            val oldFlags = i.flags; val oldTimeout = i.notificationTimeout; val oldTypes = i.eventTypes
            // نفس الإعدادات مكتوبة صراحة في XML الخدمة (site_service.xml) علشان أندرويد 5.1
            // ما يعتمدش على تعديل وقت التشغيل لوحده، وبنأكدها هنا كمان:
            // - كل النوافذ: نوصل لنافذة المتصفح حتى لو النشطة كيبورد أو قايمة
            // - أسماء الخانات + العناصر «مش مهمة»: شريط عنوان كروم بيختفي من غيرهم
            // - تحسين وصول الويب: كروم ما بيبنيش شجرة محتوى الصفحة غير لخدمة طالباها
            i.flags = i.flags or AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
                AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS or AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS or
                AccessibilityServiceInfo.FLAG_REQUEST_ENHANCED_WEB_ACCESSIBILITY
            i.eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED or
                AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED or AccessibilityEvent.TYPE_VIEW_FOCUSED or
                AccessibilityEvent.TYPE_VIEW_CLICKED
            i.feedbackType = AccessibilityServiceInfo.FEEDBACK_GENERIC
            i.notificationTimeout = 100
            val cur = i.packageNames?.toSet()
            if (cur != want || i.flags != oldFlags || i.notificationTimeout != oldTimeout || i.eventTypes != oldTypes) {
                i.packageNames = want?.toTypedArray()
                serviceInfo = i
            }
            // قراية راجعة للتشخيص: النظام طبّق الإعدادات فعلًا ولا لا (بيبان في كارت الحظر)
            val back = try { serviceInfo } catch (x: Throwable) { null }
            if (back != null) {
                val f = back.flags
                diagSvc = listOf(
                    if (back.canRetrieveWindowContent) "content=1" else "content=0",
                    if (f and AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS != 0) "windows=1" else "windows=0",
                    if (f and AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS != 0) "ids=1" else "ids=0",
                    if (back.packageNames == null) "pkgs=all" else "pkgs=" + (back.packageNames?.size ?: 0),
                    "timeout=" + back.notificationTimeout,
                ).joinToString(",")
                diagSave(true)
            }
        } catch (x: Throwable) {
            diagErr = x.javaClass.simpleName + "|" + System.currentTimeMillis()
        }
    }

    /** جذر نافذة التطبيق ده بالذات، مش شرط النافذة النشطة (الكيبورد/المنبثقة بيخطفوها) */
    private fun rootFor(pkg: String): AccessibilityNodeInfo? {
        // كروم ممكن يبقى له أكتر من نافذة (قايمة/منبثقة + الأساسية): بنفضّل اللي فيها شريط العنوان
        var fallback: AccessibilityNodeInfo? = null
        fun consider(r: AccessibilityNodeInfo): AccessibilityNodeInfo? {
            if (r.packageName?.toString() != pkg) {
                @Suppress("DEPRECATION") try { r.recycle() } catch (x: Exception) {}
                return null
            }
            val ids = Browsers.IDS[pkg]
            if (ids.isNullOrEmpty()) return r
            val hasBar = ids.any { id ->
                try { !r.findAccessibilityNodeInfosByViewId("$pkg:id/$id").isNullOrEmpty() } catch (x: Throwable) { false }
            }
            if (hasBar) return r
            if (fallback == null) fallback = r
            else @Suppress("DEPRECATION") try { r.recycle() } catch (x: Exception) {}
            return null
        }
        val r = try { rootInActiveWindow } catch (x: Throwable) { null }
        if (r != null) consider(r)?.let { return it }
        try {
            for (w in windows) {
                val wr = try { w.root } catch (x: Throwable) { null } ?: continue
                consider(wr)?.let {
                    if (fallback != null) @Suppress("DEPRECATION") try { fallback?.recycle() } catch (x: Exception) {}
                    return it
                }
            }
        } catch (x: Throwable) {}
        return fallback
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
        try { onEvent(e) } catch (x: Throwable) {
            diagErr = x.javaClass.simpleName + "|" + System.currentTimeMillis()
            try { diagSave(true) } catch (y: Throwable) {}
        }
    }

    /** دومين محظور باين في الحدث نفسه (مصدره شريط العنوان، أو نص حدث تغيير النافذة
     *  اللي المتصفح بيحط فيه الرابط أحيانًا) — كروم القديم ممكن يبعت الحدث وشجرة
     *  النافذة نفسها ما فيهاش شريط العنوان. النص ما بيتخزّنش. */
    private fun eventBlockedHost(e: AccessibilityEvent): String? {
        if (Rules.sites.isEmpty()) return null
        try {
            for (t in e.text) {
                if (t == null) continue
                val r = Pure.parseAddress(t.toString())
                if (r != null && Pure.hostBlocked(r.first, Rules.sites)) return r.first
                if (e.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
                    val hit = Pure.blockedDomainInText(t.toString(), Rules.sites)
                    if (hit != null) return hit
                }
            }
        } catch (x: Throwable) {}
        val src = try { e.source } catch (x: Throwable) { null } ?: return null
        try {
            val id = (src.viewIdResourceName ?: "").lowercase(Locale.ROOT)
            if (id.contains("url") || id.contains("address") || id.contains("omnibar") || id.contains("location")) {
                for (t in listOf(src.text?.toString(), src.contentDescription?.toString())) {
                    val r = if (t == null) null else Pure.parseAddress(t)
                    if (r != null && Pure.hostBlocked(r.first, Rules.sites)) return r.first
                    val hit = Pure.blockedDomainInText(t, Rules.sites)
                    if (hit != null) return hit
                }
            }
        } catch (x: Throwable) {
        } finally { @Suppress("DEPRECATION") try { src.recycle() } catch (x: Exception) {} }
        return null
    }

    private fun onEvent(e: AccessibilityEvent?) {
        val pkg = e?.packageName?.toString() ?: return
        val now = System.currentTimeMillis(); beat()
        diagEvents++; diagLastEvPkg = pkg; diagLastEvAt = now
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
        // الحدث نفسه ممكن يكون شايل الرابط المحظور حتى لو شجرة النافذة ما فيهاش شريط عنوان
        val evHit = eventBlockedHost(e)
        if (evHit != null) { diagNoteBrowser(pkg, "ok", now); diagSave(); blockSite(pkg, evHit, now); return }
        if (now - lastRun < 500) return
        lastRun = now
        val root = rootFor(pkg)
        if (root == null) { diagNoteBrowser(pkg, "missing", now); diagSave(); return }
        try {
            val (text, state) = Browsers.readAddressDiag(root, pkg)
            diagNoteBrowser(pkg, state, now); diagSave()
            val r = if (text == null) null else Pure.parseAddress(text)
            if (r != null) {
                Sites.see(r.first, r.second, Browsers.name(pkg), now)
                try { Cfg.p.edit().putString("last_seen_host", r.first + "|" + now).apply() } catch (x: Exception) {}
                if (Pure.hostBlocked(r.first, Rules.sites)) { blockSite(pkg, r.first, now); return }
            } else {
                // شريط العنوان ما اتقراش بس: بندوّر في الشجرة على دومين محظور كرابط.
                // لو اتقرا ومش محظور ما بندوّرش، علشان بحث جوجل عن يوتيوب ما يتقفلش.
                val (deep, nodes) = Browsers.blockedHostInTreeDiag(root, Rules.sites)
                diagTreeNodes = nodes
                if (deep != null) blockSite(pkg, deep, now)
            }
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

    fun readAddress(root: AccessibilityNodeInfo, pkg: String): String? = readAddressDiag(root, pkg).first

    /** زي readAddress + حالة شريط العنوان للتشخيص (من غير ما نخزّن النص نفسه):
     *  ok = اتقرا موقع، empty = الخانة باينة بس فاضية، nothost = فيها نص مش موقع،
     *  missing = الخانة مش باينة في الشجرة أصلًا (دي شكوى كروم القديم على أندرويد 5.1). */
    fun readAddressDiag(root: AccessibilityNodeInfo, pkg: String): Pair<String?, String> {
        var first: String? = null
        var state = "missing"
        for (id in IDS[pkg] ?: emptyList()) {
            val l = try { root.findAccessibilityNodeInfosByViewId("$pkg:id/$id") } catch (e: Exception) { null } ?: continue
            for (n in l) {
                if (state == "missing") state = "empty"
                val focused = n.isFocused && n.isEditable
                // بعض المتصفحات بتحط العنوان في الوصف مش في النص.
                // متصفح قديم ممكن يسيب شريط العنوان مركّز بعد التحميل: لو النص موقع محظور فعلًا نقفله،
                // لكن ما نسجلش موقع لسه بيتكتب. ولو خانة بحث رجّعت موقع تاني، المحظور يكسب.
                for (t in listOf(n.text?.toString(), n.contentDescription?.toString())) {
                    if (!t.isNullOrBlank() && state == "empty") state = "nothost"
                    val r = if (t == null) null else Pure.parseAddress(t)
                    if (r != null && (!focused || Pure.hostBlocked(r.first, Rules.sites))) {
                        if (Pure.hostBlocked(r.first, Rules.sites)) return Pair(t, "ok")
                        if (first == null) first = t
                    }
                }
            }
        }
        if (first != null) return Pair(first, "ok")
        val s = scan(root)
        return Pair(s, if (s != null) "ok" else state)
    }

    /** كروم القديم على أندرويد 5.1: شريط العنوان ممكن يختفي من الشجرة أو يبقى فاضي
     *  والصفحة مفتوحة. بندوّر في نصوص النافذة على دومين محظور مكتوب صراحة كرابط
     *  (youtube.com / m.youtube.com / youtu.be...) — مش كلمة يوتيوب لوحدها، علشان
     *  بحث جوجل عن يوتيوب ما يتقفلش. للحظر بس، من غير تسجيل أي موقع. */
    fun blockedHostInTree(root: AccessibilityNodeInfo, sites: Collection<String>): String? =
        blockedHostInTreeDiag(root, sites).first

    /** زي اللي فوق + عدد العناصر اللي اتفحصت للتشخيص (شجرة فاضية = الرقم صغير) */
    fun blockedHostInTreeDiag(root: AccessibilityNodeInfo, sites: Collection<String>): Pair<String?, Int> {
        if (sites.isEmpty()) return Pair(null, 0)
        val q = ArrayDeque<AccessibilityNodeInfo>(); q.add(root)
        var seen = 0
        while (q.isNotEmpty() && seen < 2000) {
            val n = q.removeFirst(); seen++
            for (x in listOf(n.text?.toString(), n.contentDescription?.toString())) {
                val hit = Pure.blockedDomainInText(x, sites)
                if (hit != null) return Pair(hit, seen)
            }
            for (k in 0 until n.childCount) { val ch = try { n.getChild(k) } catch (e: Exception) { null }; if (ch != null) q.add(ch) }
        }
        return Pair(null, seen)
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
            // تشخيص الحظر: صورة واحدة تبين السبب لو موقع محظور فتح (حزم وحالة وعدّادات بس)
            fun dstr(k: String) = try { Cfg.p.getString(k, "") ?: "" } catch (x: Exception) { "" }
            fun dlong(k: String) = try { Cfg.p.getLong(k, 0L) } catch (x: Exception) { 0L }
            fun dtime(at: Long) = if (at > 0) android.text.format.DateFormat.format("dd/MM HH:mm:ss", at).toString() else "—"
            val dBrowser = dstr("diag_browser"); val dBrowserAt = dlong("diag_browser_at")
            val urlStateAr = when (dstr("diag_url")) {
                "ok" -> "اتقرا ✓"
                "empty" -> "الخانة باينة بس فاضية ✗"
                "nothost" -> "فيها نص مش موقع ✗"
                "missing" -> "مش باين في شجرة النافذة ✗"
                else -> "لسه ما اتفحصش"
            }
            bc.addView(tv("تشخيص الحظر:", 13f, GOLD, true))
            bc.addView(tv("آخر متصفح اتشاف: " + (if (dBrowser.isEmpty()) "لسه مفيش" else dBrowser) +
                (if (dBrowserAt > 0) " — " + dtime(dBrowserAt) else ""), 12.5f, MUTED))
            bc.addView(tv("شريط العنوان: $urlStateAr", 12.5f, MUTED))
            bc.addView(tv("أحداث الخدمة: " + dlong("diag_events") + " (آخر حدث من " +
                dstr("diag_ev_pkg").ifEmpty { "—" } + " " + dtime(dlong("diag_ev_at")) + ") • فحص دوري: " +
                dlong("diag_polls") + " مرة", 12.5f, MUTED))
            bc.addView(tv("النافذة النشطة: " + dstr("diag_root").ifEmpty { "—" } + " • كل النوافذ: " +
                dstr("diag_windows").ifEmpty { "—" } + " • عناصر الشجرة آخر فحص: " +
                (try { Cfg.p.getInt("diag_tree", -1) } catch (x: Exception) { -1 }).let { if (it < 0) "—" else it.toString() }, 12.5f, MUTED))
            val svc = dstr("diag_svc")
            if (svc.isNotEmpty()) {
                fun flagAr(k: String, label: String) = label + if (svc.contains("$k=1")) " ✓" else " ✗"
                bc.addView(tv("إعدادات الخدمة عند النظام: " + flagAr("content", "قراية المحتوى") + " • " +
                    flagAr("windows", "كل النوافذ") + " • " + flagAr("ids", "أسماء الخانات") + " • متابعة: " +
                    (if (svc.contains("pkgs=all")) "كل التطبيقات" else "قايمة") + " • مهلة الأحداث: " +
                    svc.substringAfter("timeout=", "—") + "ms", 12.5f, MUTED))
            }
            val dErr = dstr("diag_err")
            if (dErr.isNotEmpty()) bc.addView(tv("آخر غلطة في الخدمة: " + dErr.substringBeforeLast('|') +
                " — " + dtime(dErr.substringAfterLast('|', "").toLongOrNull() ?: 0L), 12.5f, BAD))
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

/* A2R-ASSETS-BEGIN sha256=19c9b6d6ebaf1f15096edb4c5e356cc93f0b8c9992c8fc21c466444357d755c3 bytes=290731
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
qFIqueHJ/8Jm6G5USendkzJFuZTGT7J177WraR3DWSD/dGJeD7CeSk87eCl26fiRbTPwKtHUeb0ovUPy5zDZJPL3MYZMJpfKj05vSVEo51WwiW0F+flvkdNH
e346b8tH4XOXdJaSXeoEfUYrqBpW6InYubmfuqUCLfPSc3kSdmWJggqSLy3iFe+sLPwBUEsBAhQDFAAAAAgAAAAhXBEipuwvDwAAMg8AABgAAAAAAAAAAAAA
AIABAAAAAHJlcy9kcmF3YWJsZS9pY19zdGF0LnBuZ1BLAQIUAxQAAAAIAAAAIVxT2pU9mgAAAAsBAAAlAAAAAAAAAAAAAACAAWUPAAByZXMvbWlwbWFwLWFu
eWRwaS12MjYvaWNfbGF1bmNoZXIueG1sUEsBAhQDFAAAAAgAAAAhXFPalT2aAAAACwEAACsAAAAAAAAAAAAAAIABQhAAAHJlcy9taXBtYXAtYW55ZHBpLXYy
Ni9pY19sYXVuY2hlcl9yb3VuZC54bWxQSwECFAMUAAAACAAAACFcCvu1j2AZAABbGQAAHwAAAAAAAAAAAAAAgAElEQAAcmVzL21pcG1hcC1oZHBpL2ljX2xh
dW5jaGVyLnBuZ1BLAQIUAxQAAAAIAAAAIVz94NCxHSIAABgiAAAqAAAAAAAAAAAAAACAAcIqAAByZXMvbWlwbWFwLWhkcGkvaWNfbGF1bmNoZXJfYmFja2dy
b3VuZC5wbmdQSwECFAMUAAAACAAAACFc63LP34MiAAAIIwAAKgAAAAAAAAAAAAAAgAEnTQAAcmVzL21pcG1hcC1oZHBpL2ljX2xhdW5jaGVyX2ZvcmVncm91
bmQucG5nUEsBAhQDFAAAAAgAAAAhXBQZN/mVGwAAkBsAACUAAAAAAAAAAAAAAIAB8m8AAHJlcy9taXBtYXAtaGRwaS9pY19sYXVuY2hlcl9yb3VuZC5wbmdQ
SwECFAMUAAAACAAAACFcNN6dAQYOAAABDgAAHwAAAAAAAAAAAAAAgAHKiwAAcmVzL21pcG1hcC1tZHBpL2ljX2xhdW5jaGVyLnBuZ1BLAQIUAxQAAAAIAAAA
IVxpcpxbRxMAAEITAAAqAAAAAAAAAAAAAACAAQ2aAAByZXMvbWlwbWFwLW1kcGkvaWNfbGF1bmNoZXJfYmFja2dyb3VuZC5wbmdQSwECFAMUAAAACAAAACFc
ZPWG9IUTAAC6EwAAKgAAAAAAAAAAAAAAgAGcrQAAcmVzL21pcG1hcC1tZHBpL2ljX2xhdW5jaGVyX2ZvcmVncm91bmQucG5nUEsBAhQDFAAAAAgAAAAhXOLx
5qK4DwAAsw8AACUAAAAAAAAAAAAAAIABacEAAHJlcy9taXBtYXAtbWRwaS9pY19sYXVuY2hlcl9yb3VuZC5wbmdQSwECFAMUAAAACAAAACFcrEF8O2MnAABe
JwAAIAAAAAAAAAAAAAAAgAFk0QAAcmVzL21pcG1hcC14aGRwaS9pY19sYXVuY2hlci5wbmdQSwECFAMUAAAACAAAACFcGJDaIPAwAADrMAAAKwAAAAAAAAAA
AAAAgAEF+QAAcmVzL21pcG1hcC14aGRwaS9pY19sYXVuY2hlcl9iYWNrZ3JvdW5kLnBuZ1BLAQIUAxQAAAAIAAAAIVwOxUPhizIAALYzAAArAAAAAAAAAAAA
AACAAT4qAQByZXMvbWlwbWFwLXhoZHBpL2ljX2xhdW5jaGVyX2ZvcmVncm91bmQucG5nUEsBAhQDFAAAAAgAAAAhXKUCeW/AKQAAuykAACYAAAAAAAAAAAAA
AIABEl0BAHJlcy9taXBtYXAteGhkcGkvaWNfbGF1bmNoZXJfcm91bmQucG5nUEsBAhQDFAAAAAgAAAAhXJLNT/kCRgAA+EUAACEAAAAAAAAAAAAAAIABFocB
AHJlcy9taXBtYXAteHhoZHBpL2ljX2xhdW5jaGVyLnBuZ1BLAQIUAxQAAAAIAAAAIVwnRDyu5EUAAG5GAAAsAAAAAAAAAAAAAACAAVfNAQByZXMvbWlwbWFw
LXh4aGRwaS9pY19sYXVuY2hlcl9iYWNrZ3JvdW5kLnBuZ1BLAQIUAxQAAAAIAAAAIVwKw50SKFoAAHZcAAAsAAAAAAAAAAAAAACAAYUTAgByZXMvbWlwbWFw
LXh4aGRwaS9pY19sYXVuY2hlcl9mb3JlZ3JvdW5kLnBuZ1BLAQIUAxQAAAAIAAAAIVyoqD91UUkAAEdJAAAnAAAAAAAAAAAAAACAAfdtAgByZXMvbWlwbWFw
LXh4aGRwaS9pY19sYXVuY2hlcl9yb3VuZC5wbmdQSwECFAMUAAAACAAAACFcxV2zURlnAAAPZwAAIgAAAAAAAAAAAAAAgAGNtwIAcmVzL21pcG1hcC14eHho
ZHBpL2ljX2xhdW5jaGVyLnBuZ1BLAQIUAxQAAAAIAAAAIVy7FCvGXVgAADVaAAAtAAAAAAAAAAAAAACAAeYeAwByZXMvbWlwbWFwLXh4eGhkcGkvaWNfbGF1
bmNoZXJfYmFja2dyb3VuZC5wbmdQSwECFAMUAAAACAAAACFcZ8W0AFt1AAAOeQAALQAAAAAAAAAAAAAAgAGOdwMAcmVzL21pcG1hcC14eHhoZHBpL2ljX2xh
dW5jaGVyX2ZvcmVncm91bmQucG5nUEsBAhQDFAAAAAgAAAAhXDLaiG83bAAALWwAACgAAAAAAAAAAAAAAIABNO0DAHJlcy9taXBtYXAteHh4aGRwaS9pY19s
YXVuY2hlcl9yb3VuZC5wbmdQSwECFAMUAAAACAAAACFc93lBWX0BAAByAgAAFgAAAAAAAAAAAAAAgAGxWQQAcmVzL3ZhbHVlcy9zdHJpbmdzLnhtbFBLAQIU
AxQAAAAIAAAAIVyqQHX77QIAAPoFAAAYAAAAAAAAAAAAAACAAWJbBAByZXMveG1sL3NpdGVfc2VydmljZS54bWxQSwUGAAAAABkAGQAkCAAAhV4EAAAA
A2R-ASSETS-END */
