package org.telegram.ui.Components;

import static org.telegram.messenger.AndroidUtilities.dp;
import static org.telegram.messenger.LocaleController.formatString;
import static org.telegram.messenger.LocaleController.getString;

import android.app.Activity;
import android.content.Context;
import android.content.DialogInterface;
import android.net.Uri;
import android.text.InputType;
import android.text.SpannableStringBuilder;
import android.text.TextUtils;
import android.util.TypedValue;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.R;
import org.telegram.messenger.UserConfig;
import org.telegram.messenger.UserObject;
import org.telegram.messenger.Utilities;
import org.telegram.messenger.safety.CasChecker;
import org.telegram.messenger.safety.Finding;
import org.telegram.messenger.safety.LinkAnalyzer;
import org.telegram.messenger.safety.LinkInspector;
import org.telegram.messenger.safety.ScamShield;
import org.telegram.messenger.safety.TrustAnalyzer;
import org.telegram.messenger.safety.Verdict;
import org.telegram.tgnet.TLRPC;
import org.telegram.ui.ActionBar.AlertDialog;
import org.telegram.ui.ActionBar.BaseFragment;
import org.telegram.ui.ActionBar.Theme;

import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** The screens for Scam Shield: the link warning, the safe inspection and the trust card. */
public final class ScamShieldAlerts {

    private ScamShieldAlerts() {
    }

    private static final int MAX_REASONS = 4;

    // ---- Links ----------------------------------------------------------------------------

    /**
     * Called before any web link opens. When the link looks risky, shows the warning and returns
     * true, so the caller stops. "Open anyway" runs {@code openAgain}.
     */
    public static boolean interceptOpen(Context context, Uri uri, Runnable openAgain) {
        try {
            if (!(context instanceof Activity) || uri == null) return false;
            String scheme = uri.getScheme();
            if (scheme != null && !"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)
                    && !"intent".equalsIgnoreCase(scheme) && !"javascript".equalsIgnoreCase(scheme)) {
                return false;
            }
            String url = uri.toString();
            LinkAnalyzer.Report report = ScamShield.getInstance().warningFor(url, null);
            if (report == null) return false;
            showLinkWarning(context, report, null, null, () -> {
                ScamShield.getInstance().allowOnce(url);
                openAgain.run();
            });
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /** The warning shown instead of opening a risky link. */
    public static void showLinkWarning(Context context, LinkAnalyzer.Report report, TLRPC.WebPage webPage,
                                       Theme.ResourcesProvider rp, Runnable openAnyway) {
        if (!AndroidUtilities.isContextSafe(context)) return;
        boolean dangerous = report.verdict == Verdict.DANGEROUS;
        AlertDialog.Builder b = new AlertDialog.Builder(context, rp);
        b.setTopAnimation(dangerous ? R.raw.error : R.raw.info, 52, false, Theme.getColor(dangerous ? Theme.key_text_RedBold : Theme.key_dialogTopBackground, rp));
        b.setTitle(getString(dangerous ? R.string.ScamShieldDangerousTitle : R.string.ScamShieldSuspiciousTitle));

        LinearLayout box = column(context);
        addLine(box, context, rp, formatString(R.string.ScamShieldSite, report.host == null ? report.url : report.host), true);
        if (report.imitates != null) {
            addLine(box, context, rp, formatString(R.string.ScamShieldImitates, report.imitates), true);
        }
        addReasons(box, context, rp, report.findings);
        addWhatsInside(box, context, rp, report, webPage);
        addBlockSiteLink(box, context, rp, report.site);
        b.setView(box);

        b.setNegativeButton(getString(R.string.ScamShieldGoBack), null);
        b.setNeutralButton(getString(R.string.ScamShieldInspect), (d, w) -> inspect(context, report.url, rp, openAnyway));
        b.setPositiveButton(getString(R.string.ScamShieldOpenAnyway), (d, w) -> openAnyway.run());
        AlertDialog dialog = b.show();
        TextView open = (TextView) dialog.getButton(DialogInterface.BUTTON_POSITIVE);
        if (open != null) open.setTextColor(Theme.getColor(Theme.key_text_RedBold, rp));
    }

    /**
     * "Inspect link": follows the link's redirects from this phone without running the page, so
     * you can see where it really goes. The site sees your IP address, so this only runs on a tap,
     * and the first time it explains that.
     */
    public static void inspect(Context context, String url, Theme.ResourcesProvider rp, Runnable openAnyway) {
        ScamShield shield = ScamShield.getInstance();
        if (!shield.get(ScamShield.KEY_INSPECT_EXPLAINED)) {
            AlertDialog.Builder b = new AlertDialog.Builder(context, rp);
            b.setTitle(getString(R.string.ScamShieldInspectTitle));
            b.setMessage(getString(R.string.ScamShieldInspectExplain));
            b.setNegativeButton(getString(R.string.Cancel), null);
            b.setPositiveButton(getString(R.string.ScamShieldInspect), (d, w) -> {
                shield.set(ScamShield.KEY_INSPECT_EXPLAINED, true);
                runInspection(context, url, rp, openAnyway);
            });
            b.show();
            return;
        }
        runInspection(context, url, rp, openAnyway);
    }

    private static void runInspection(Context context, String url, Theme.ResourcesProvider rp, Runnable openAnyway) {
        AlertDialog progress = new AlertDialog(context, AlertDialog.ALERT_TYPE_SPINNER, rp);
        progress.setCanCancel(true);
        progress.show();
        final LinkAnalyzer analyzer = ScamShield.getInstance().analyzer();
        Utilities.globalQueue.postRunnable(() -> {
            LinkInspector.Result result = new LinkInspector(analyzer).inspect(url);
            AndroidUtilities.runOnUIThread(() -> {
                try {
                    progress.dismiss();
                } catch (Exception ignore) {
                }
                if (AndroidUtilities.isContextSafe(context)) showInspection(context, result, rp, openAnyway);
            });
        });
    }

    private static void showInspection(Context context, LinkInspector.Result r, Theme.ResourcesProvider rp, Runnable openAnyway) {
        AlertDialog.Builder b = new AlertDialog.Builder(context, rp);
        b.setTitle(getString(R.string.ScamShieldInspectResult));
        LinearLayout box = column(context);
        addLine(box, context, rp, verdictLine(r.verdict), true);
        if (r.error != null) {
            addLine(box, context, rp, formatString(R.string.ScamShieldInspectFailed, r.error), false);
        }
        if (r.hops.size() > 1) {
            addLine(box, context, rp, formatString(R.string.ScamShieldRedirects, r.hops.size() - 1), false);
        }
        if (r.finalUrl != null) {
            addLine(box, context, rp, formatString(R.string.ScamShieldEndsAt, hostOf(r.finalUrl)), false);
        }
        if (r.title != null) addLine(box, context, rp, formatString(R.string.ScamShieldPageTitle, r.title), false);
        if (r.asksForPassword) addLine(box, context, rp, getString(R.string.ScamShieldAsksPassword), true);
        if (r.fileName != null) addLine(box, context, rp, formatString(R.string.ScamShieldDownloads, r.fileName), true);
        for (LinkInspector.Hop hop : r.hops) {
            if (hop.report != null && hop.report.verdict.isRisky()) {
                addReasons(box, context, rp, hop.report.findings);
                break;
            }
        }
        b.setView(box);
        b.setNegativeButton(getString(R.string.ScamShieldGoBack), null);
        if (openAnyway != null) {
            b.setPositiveButton(getString(r.verdict.isRisky() ? R.string.ScamShieldOpenAnyway : R.string.Open), (d, w) -> openAnyway.run());
        }
        AlertDialog dialog = b.show();
        if (r.verdict.isRisky()) {
            TextView open = (TextView) dialog.getButton(DialogInterface.BUTTON_POSITIVE);
            if (open != null) open.setTextColor(Theme.getColor(Theme.key_text_RedBold, rp));
        }
    }

    private static String hostOf(String url) {
        try {
            String host = Uri.parse(url).getHost();
            return host == null ? url : host;
        } catch (Exception e) {
            return url;
        }
    }

    // ---- People ---------------------------------------------------------------------------

    /**
     * A short note at the top of a private chat with a stranger, like "New account, no shared
     * groups". Shows only when something looks off, so trusted chats stay quiet.
     */
    public static void maybeShowStrangerNote(BaseFragment fragment, TLRPC.User user) {
        ScamShield shield = ScamShield.getInstance();
        if (fragment == null || user == null || !shield.get(ScamShield.KEY_STRANGER_CARD) || user.bot || UserObject.isUserSelf(user)) return;
        TrustAnalyzer.Card card = TrustAnalyzer.analyze(shield.trustInput(fragment.getCurrentAccount(), user, null));
        if (card.level != TrustAnalyzer.Level.CAUTION && card.level != TrustAnalyzer.Level.HIGH_RISK) return;
        String text = getString(card.level == TrustAnalyzer.Level.HIGH_RISK ? R.string.ScamShieldStrangerHighRisk : R.string.ScamShieldStrangerCaution);
        String why = firstWarnings(card, 2);
        BulletinFactory.of(fragment).createSimpleBulletin(R.raw.error, text, why, getString(R.string.ScamShieldTrustCardOpen),
                () -> showTrustCard(fragment, user)).show();
    }

    /** The trust card: what this account looks like, from facts on your phone. */
    public static void showTrustCard(BaseFragment fragment, TLRPC.User user) {
        showTrustCard(fragment, user, null);
    }

    private static void showTrustCard(BaseFragment fragment, TLRPC.User user, CasChecker.Result cas) {
        if (fragment == null || user == null || fragment.getParentActivity() == null) return;
        Context context = fragment.getParentActivity();
        Theme.ResourcesProvider rp = fragment.getResourceProvider();
        ScamShield shield = ScamShield.getInstance();
        TrustAnalyzer.Card card = TrustAnalyzer.analyze(shield.trustInput(fragment.getCurrentAccount(), user, cas == null ? null : cas.banned));

        AlertDialog.Builder b = new AlertDialog.Builder(context, rp);
        b.setTitle(formatString(R.string.ScamShieldTrustTitle, UserObject.getUserName(user)));
        LinearLayout box = column(context);
        addLine(box, context, rp, levelLine(card.level), true);
        if (card.accountAge != null) addLine(box, context, rp, formatString(R.string.ScamShieldAccountAge, card.accountAge), false);
        for (TrustAnalyzer.Fact f : card.facts) {
            addLine(box, context, rp, (f.good ? "✓ " : "⚠ ") + f.text, false);
        }
        if (cas != null && cas.error != null) {
            addLine(box, context, rp, getString(R.string.ScamShieldCasFailed), false);
        }
        addLine(box, context, rp, getString(R.string.ScamShieldNoReportCounts), false).setTextColor(Theme.getColor(Theme.key_dialogTextGray3, rp));

        final AlertDialog[] holder = new AlertDialog[1];
        final String note = shield.getNote(user.id);
        if (!TextUtils.isEmpty(note)) addLine(box, context, rp, formatString(R.string.ScamShieldYourNote, note), false);
        addLink(box, context, rp, getString(TextUtils.isEmpty(note) ? R.string.ScamShieldAddNote : R.string.ScamShieldEditNote),
                holder, () -> editNote(fragment, user));
        if (shield.get(ScamShield.KEY_CAS) && cas == null) {
            addLink(box, context, rp, getString(R.string.ScamShieldCasCheck), holder, () -> checkCas(fragment, user));
        }
        b.setView(box);

        TrustAnalyzer.MyMark mark = shield.getMark(user.id);
        b.setNegativeButton(getString(R.string.Close), null);
        if (mark == TrustAnalyzer.MyMark.NONE) {
            b.setNeutralButton(getString(R.string.ScamShieldMarkRisky), (d, w) -> shield.setMark(user.id, TrustAnalyzer.MyMark.BLOCKED));
            b.setPositiveButton(getString(R.string.ScamShieldMarkTrusted), (d, w) -> shield.setMark(user.id, TrustAnalyzer.MyMark.TRUSTED));
        } else {
            b.setPositiveButton(getString(R.string.ScamShieldClearMark), (d, w) -> shield.setMark(user.id, TrustAnalyzer.MyMark.NONE));
        }
        holder[0] = b.create();
        fragment.showDialog(holder[0]);
    }

    private static void editNote(BaseFragment fragment, TLRPC.User user) {
        Context context = fragment.getParentActivity();
        if (context == null) return;
        Theme.ResourcesProvider rp = fragment.getResourceProvider();
        EditTextBoldCursor edit = new EditTextBoldCursor(context);
        edit.setText(ScamShield.getInstance().getNote(user.id));
        edit.setTextSize(TypedValue.COMPLEX_UNIT_DIP, 16);
        edit.setTextColor(Theme.getColor(Theme.key_dialogTextBlack, rp));
        edit.setHintText(getString(R.string.ScamShieldNoteHint));
        edit.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        edit.setMaxLines(4);
        edit.setBackground(null);
        edit.setLineColors(Theme.getColor(Theme.key_dialogInputField, rp), Theme.getColor(Theme.key_dialogInputFieldActivated, rp), Theme.getColor(Theme.key_text_RedBold, rp));
        LinearLayout box = column(context);
        box.addView(edit, LayoutHelper.createLinear(LayoutHelper.MATCH_PARENT, LayoutHelper.WRAP_CONTENT, 24, 0, 24, 8));
        AlertDialog.Builder b = new AlertDialog.Builder(context, rp);
        b.setTitle(getString(R.string.ScamShieldNoteTitle));
        b.setMessage(getString(R.string.ScamShieldNoteExplain));
        b.setView(box);
        b.setNegativeButton(getString(R.string.Cancel), null);
        b.setPositiveButton(getString(R.string.Save), (d, w) -> {
            ScamShield.getInstance().setNote(user.id, edit.getText() == null ? "" : edit.getText().toString());
            showTrustCard(fragment, user);
        });
        fragment.showDialog(b.create());
    }

    private static void checkCas(BaseFragment fragment, TLRPC.User user) {
        Context context = fragment.getParentActivity();
        if (context == null) return;
        AlertDialog progress = new AlertDialog(context, AlertDialog.ALERT_TYPE_SPINNER, fragment.getResourceProvider());
        progress.show();
        final long id = user.id;
        final String key = ScamShield.getInstance().getCasApiKey();
        Utilities.globalQueue.postRunnable(() -> {
            CasChecker.Result r = new CasChecker().check(id, key);
            AndroidUtilities.runOnUIThread(() -> {
                try {
                    progress.dismiss();
                } catch (Exception ignore) {
                }
                showTrustCard(fragment, user, r);
            });
        });
    }

    // ---- Settings helpers -----------------------------------------------------------------

    /** Asks for a site to add to your private blocklist. */
    public static void askToBlockSite(BaseFragment fragment, Runnable done) {
        Context context = fragment.getParentActivity();
        if (context == null) return;
        Theme.ResourcesProvider rp = fragment.getResourceProvider();
        EditTextBoldCursor edit = new EditTextBoldCursor(context);
        edit.setTextSize(TypedValue.COMPLEX_UNIT_DIP, 16);
        edit.setTextColor(Theme.getColor(Theme.key_dialogTextBlack, rp));
        edit.setHintText("example.com");
        edit.setSingleLine(true);
        edit.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        edit.setBackground(null);
        edit.setLineColors(Theme.getColor(Theme.key_dialogInputField, rp), Theme.getColor(Theme.key_dialogInputFieldActivated, rp), Theme.getColor(Theme.key_text_RedBold, rp));
        LinearLayout box = column(context);
        box.addView(edit, LayoutHelper.createLinear(LayoutHelper.MATCH_PARENT, LayoutHelper.WRAP_CONTENT, 24, 0, 24, 8));
        AlertDialog.Builder b = new AlertDialog.Builder(context, rp);
        b.setTitle(getString(R.string.ScamShieldBlockSite));
        b.setView(box);
        b.setNegativeButton(getString(R.string.Cancel), null);
        b.setPositiveButton(getString(R.string.ScamShieldBlock), (d, w) -> {
            String text = edit.getText() == null ? "" : edit.getText().toString().trim();
            String site = LinkAnalyzer.registrableDomain(text.contains("://") ? hostOf(text) : text.split("/")[0]);
            if (site != null && site.contains(".")) {
                ScamShield.getInstance().blockSite(site, true);
                if (done != null) done.run();
            }
        });
        fragment.showDialog(b.create());
    }

    // ---- Small view helpers ---------------------------------------------------------------

    private static LinearLayout column(Context context) {
        LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(4), 0, dp(4));
        return box;
    }

    private static TextView addLine(LinearLayout box, Context context, Theme.ResourcesProvider rp, CharSequence text, boolean bold) {
        TextView tv = new TextView(context);
        tv.setText(text);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_DIP, 15);
        tv.setTextColor(Theme.getColor(Theme.key_dialogTextBlack, rp));
        if (bold) tv.setTypeface(AndroidUtilities.bold());
        tv.setMaxLines(6);
        tv.setEllipsize(TextUtils.TruncateAt.END);
        box.addView(tv, LayoutHelper.createLinear(LayoutHelper.MATCH_PARENT, LayoutHelper.WRAP_CONTENT, 24, 3, 24, 3));
        return tv;
    }

    /** A tappable blue line inside a dialog. It closes the dialog in {@code holder}, then runs. */
    private static void addLink(LinearLayout box, Context context, Theme.ResourcesProvider rp, CharSequence text, AlertDialog[] holder, Runnable onClick) {
        TextView tv = addLine(box, context, rp, text, true);
        tv.setTextColor(Theme.getColor(Theme.key_dialogTextBlue, rp));
        tv.setPadding(0, dp(6), 0, dp(6));
        tv.setOnClickListener(v -> {
            if (holder[0] != null) holder[0].dismiss();
            onClick.run();
        });
    }

    private static void addReasons(LinearLayout box, Context context, Theme.ResourcesProvider rp, List<Finding> findings) {
        if (findings == null || findings.isEmpty()) return;
        addLine(box, context, rp, getString(R.string.ScamShieldWhy), true);
        Set<String> seen = new HashSet<>();
        int shown = 0;
        for (Finding f : findings) {
            if (shown >= MAX_REASONS) break;
            if (f.weight < 10 || !seen.add(f.message)) continue;
            addLine(box, context, rp, "• " + f.message, false);
            shown++;
        }
    }

    private static void addWhatsInside(LinearLayout box, Context context, Theme.ResourcesProvider rp, LinkAnalyzer.Report report, TLRPC.WebPage webPage) {
        SpannableStringBuilder inside = new SpannableStringBuilder();
        if (webPage != null) {
            if (!TextUtils.isEmpty(webPage.site_name)) inside.append(webPage.site_name);
            if (!TextUtils.isEmpty(webPage.title)) {
                if (inside.length() > 0) inside.append(": ");
                inside.append(webPage.title);
            }
        }
        if (report.fileName != null) {
            if (inside.length() > 0) inside.append("\n");
            inside.append(formatString(R.string.ScamShieldDownloads, report.fileName));
        }
        if (report.shortLink) {
            if (inside.length() > 0) inside.append("\n");
            inside.append(getString(R.string.ScamShieldShortLink));
        }
        if (inside.length() == 0) return;
        addLine(box, context, rp, getString(R.string.ScamShieldWhatsInside), true);
        addLine(box, context, rp, inside, false);
    }

    private static void addBlockSiteLink(LinearLayout box, Context context, Theme.ResourcesProvider rp, String site) {
        if (site == null || ScamShield.getInstance().getBlockedSites().contains(site.toLowerCase(Locale.ROOT))) return;
        TextView tv = addLine(box, context, rp, formatString(R.string.ScamShieldBlockThisSite, site), false);
        tv.setTextColor(Theme.getColor(Theme.key_dialogTextBlue, rp));
        tv.setPadding(0, dp(6), 0, dp(2));
        tv.setOnClickListener(v -> {
            ScamShield.getInstance().blockSite(site, true);
            tv.setText(formatString(R.string.ScamShieldBlocked, site));
            tv.setTextColor(Theme.getColor(Theme.key_dialogTextGray3, rp));
            tv.setOnClickListener(null);
        });
    }

    private static String verdictLine(Verdict v) {
        switch (v) {
            case DANGEROUS:
                return getString(R.string.ScamShieldBadgeDangerous);
            case SUSPICIOUS:
                return getString(R.string.ScamShieldBadgeSuspicious);
            case TRUSTED:
                return getString(R.string.ScamShieldBadgeTrusted);
            default:
                return getString(R.string.ScamShieldBadgeNoRedFlags);
        }
    }

    private static String levelLine(TrustAnalyzer.Level level) {
        switch (level) {
            case TRUSTED:
                return getString(R.string.ScamShieldLevelTrusted);
            case LOOKS_OK:
                return getString(R.string.ScamShieldLevelOk);
            case CAUTION:
                return getString(R.string.ScamShieldLevelCaution);
            case HIGH_RISK:
                return getString(R.string.ScamShieldLevelHighRisk);
            default:
                return getString(R.string.ScamShieldLevelUnknown);
        }
    }

    private static String firstWarnings(TrustAnalyzer.Card card, int max) {
        StringBuilder sb = new StringBuilder();
        int n = 0;
        for (TrustAnalyzer.Fact f : card.facts) {
            if (f.good) continue;
            if (sb.length() > 0) sb.append(". ");
            sb.append(f.text);
            if (++n >= max) break;
        }
        return sb.toString();
    }
}
