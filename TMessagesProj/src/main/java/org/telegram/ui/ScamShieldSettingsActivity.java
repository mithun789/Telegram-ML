package org.telegram.ui;

import static org.telegram.messenger.LocaleController.formatString;
import static org.telegram.messenger.LocaleController.getString;

import android.content.Context;
import android.text.InputType;
import android.util.TypedValue;
import android.view.View;
import android.widget.LinearLayout;

import org.telegram.messenger.R;
import org.telegram.messenger.safety.ScamShield;
import org.telegram.ui.ActionBar.AlertDialog;
import org.telegram.ui.ActionBar.Theme;
import org.telegram.ui.Components.EditTextBoldCursor;
import org.telegram.ui.Components.LayoutHelper;
import org.telegram.ui.Components.ScamShieldAlerts;
import org.telegram.ui.Components.UItem;
import org.telegram.ui.Components.UniversalAdapter;
import org.telegram.ui.Components.UniversalFragment;

import java.util.ArrayList;
import java.util.Collections;

/** Settings > Privacy and Security > Scam Shield. */
public class ScamShieldSettingsActivity extends UniversalFragment {

    private static final int ID_ENABLED = 1, ID_BADGES = 2, ID_WARN_OPEN = 3, ID_SCAN_TEXT = 4,
            ID_STRANGER = 5, ID_CAS = 6, ID_CAS_KEY = 7, ID_BLOCK_SITE = 8;
    private static final int ID_SITE_BASE = 1000;

    private final ArrayList<String> sites = new ArrayList<>();

    @Override
    protected CharSequence getTitle() {
        return getString(R.string.ScamShield);
    }

    @Override
    protected void fillItems(ArrayList<UItem> items, UniversalAdapter adapter) {
        ScamShield s = ScamShield.getInstance();
        boolean on = s.isEnabled();
        items.add(UItem.asCheck(ID_ENABLED, getString(R.string.ScamShieldEnable)).setChecked(on));
        items.add(UItem.asShadow(getString(R.string.ScamShieldEnableInfo)));
        if (!on) return;

        items.add(UItem.asHeader(getString(R.string.ScamShieldLinksHeader)));
        items.add(UItem.asCheck(ID_BADGES, getString(R.string.ScamShieldBadges)).setChecked(s.get(ScamShield.KEY_BADGES)));
        items.add(UItem.asCheck(ID_WARN_OPEN, getString(R.string.ScamShieldWarnOpen)).setChecked(s.get(ScamShield.KEY_WARN_OPEN)));
        items.add(UItem.asCheck(ID_SCAN_TEXT, getString(R.string.ScamShieldScanText)).setChecked(s.get(ScamShield.KEY_SCAN_TEXT)));
        items.add(UItem.asShadow(getString(R.string.ScamShieldLinksInfo)));

        items.add(UItem.asHeader(getString(R.string.ScamShieldPeopleHeader)));
        items.add(UItem.asCheck(ID_STRANGER, getString(R.string.ScamShieldStrangerNote)).setChecked(s.get(ScamShield.KEY_STRANGER_CARD)));
        items.add(UItem.asCheck(ID_CAS, getString(R.string.ScamShieldCas)).setChecked(s.get(ScamShield.KEY_CAS)));
        if (s.get(ScamShield.KEY_CAS)) {
            String key = s.getCasApiKey();
            items.add(UItem.asButton(ID_CAS_KEY, getString(R.string.ScamShieldCasKey),
                    key.isEmpty() ? getString(R.string.ScamShieldCasKeyNone) : getString(R.string.ScamShieldCasKeySet)));
        }
        items.add(UItem.asShadow(getString(R.string.ScamShieldPeopleInfo)));

        items.add(UItem.asHeader(getString(R.string.ScamShieldBlocklistHeader)));
        items.add(UItem.asButton(ID_BLOCK_SITE, R.drawable.msg_block, getString(R.string.ScamShieldBlockSite)));
        sites.clear();
        sites.addAll(s.getBlockedSites());
        Collections.sort(sites);
        for (int i = 0; i < sites.size(); i++) {
            items.add(UItem.asButton(ID_SITE_BASE + i, sites.get(i), getString(R.string.ScamShieldRemove)));
        }
        items.add(UItem.asShadow(getString(R.string.ScamShieldBlocklistInfo)));
    }

    @Override
    protected void onClick(UItem item, View view, int position, float x, float y) {
        ScamShield s = ScamShield.getInstance();
        switch (item.id) {
            case ID_ENABLED:
                s.set(ScamShield.KEY_ENABLED, !s.isEnabled());
                break;
            case ID_BADGES:
                toggle(ScamShield.KEY_BADGES);
                break;
            case ID_WARN_OPEN:
                toggle(ScamShield.KEY_WARN_OPEN);
                break;
            case ID_SCAN_TEXT:
                toggle(ScamShield.KEY_SCAN_TEXT);
                break;
            case ID_STRANGER:
                toggle(ScamShield.KEY_STRANGER_CARD);
                break;
            case ID_CAS:
                toggle(ScamShield.KEY_CAS);
                break;
            case ID_CAS_KEY:
                askCasKey();
                return;
            case ID_BLOCK_SITE:
                ScamShieldAlerts.askToBlockSite(this, this::refresh);
                return;
            default:
                int index = item.id - ID_SITE_BASE;
                if (index >= 0 && index < sites.size()) {
                    s.blockSite(sites.get(index), false);
                }
                break;
        }
        refresh();
    }

    @Override
    protected boolean onLongClick(UItem item, View view, int position, float x, float y) {
        return false;
    }

    private void toggle(String key) {
        ScamShield s = ScamShield.getInstance();
        s.set(key, !s.get(key));
    }

    private void refresh() {
        if (listView != null && listView.adapter != null) listView.adapter.update(true);
    }

    private void askCasKey() {
        Context context = getParentActivity();
        if (context == null) return;
        EditTextBoldCursor edit = new EditTextBoldCursor(context);
        edit.setText(ScamShield.getInstance().getCasApiKey());
        edit.setTextSize(TypedValue.COMPLEX_UNIT_DIP, 16);
        edit.setTextColor(Theme.getColor(Theme.key_dialogTextBlack, getResourceProvider()));
        edit.setSingleLine(true);
        edit.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        edit.setBackground(null);
        edit.setLineColors(Theme.getColor(Theme.key_dialogInputField, getResourceProvider()),
                Theme.getColor(Theme.key_dialogInputFieldActivated, getResourceProvider()),
                Theme.getColor(Theme.key_text_RedBold, getResourceProvider()));
        LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.VERTICAL);
        box.addView(edit, LayoutHelper.createLinear(LayoutHelper.MATCH_PARENT, LayoutHelper.WRAP_CONTENT, 24, 0, 24, 8));
        AlertDialog.Builder b = new AlertDialog.Builder(context, getResourceProvider());
        b.setTitle(getString(R.string.ScamShieldCasKey));
        b.setMessage(getString(R.string.ScamShieldCasKeyInfo));
        b.setView(box);
        b.setNegativeButton(getString(R.string.Cancel), null);
        b.setPositiveButton(getString(R.string.Save), (d, w) -> {
            ScamShield.getInstance().setCasApiKey(edit.getText() == null ? "" : edit.getText().toString());
            refresh();
        });
        showDialog(b.create());
    }
}
