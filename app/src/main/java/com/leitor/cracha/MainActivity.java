package com.leitor.cracha;

import android.app.Activity;
import android.nfc.NdefMessage;
import android.nfc.NdefRecord;
import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.tech.MifareClassic;
import android.nfc.tech.Ndef;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.math.BigInteger;
import java.nio.charset.Charset;
import java.util.Arrays;

public class MainActivity extends Activity implements NfcAdapter.ReaderCallback {

    private NfcAdapter nfc;
    private TextView tvMatricula, tvDetalhes;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        int p = (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, 16,
                getResources().getDisplayMetrics());
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(p, p, p, p);

        tvMatricula = new TextView(this);
        tvMatricula.setTextSize(34);
        tvMatricula.setGravity(Gravity.CENTER);
        tvMatricula.setText("Aproxime o crachá\nda parte de trás do celular");
        root.addView(tvMatricula);

        tvDetalhes = new TextView(this);
        tvDetalhes.setTextSize(14);
        tvDetalhes.setTextIsSelectable(true);
        tvDetalhes.setPadding(0, p, 0, 0);
        ScrollView sv = new ScrollView(this);
        sv.addView(tvDetalhes);
        root.addView(sv);
        setContentView(root);

        nfc = NfcAdapter.getDefaultAdapter(this);
        if (nfc == null) tvMatricula.setText("Este celular não tem NFC");
        else if (!nfc.isEnabled()) tvMatricula.setText("Ative o NFC nas configurações");
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (nfc != null && nfc.isEnabled()) {
            nfc.enableReaderMode(this, this,
                    NfcAdapter.FLAG_READER_NFC_A | NfcAdapter.FLAG_READER_NFC_B
                            | NfcAdapter.FLAG_READER_NFC_F | NfcAdapter.FLAG_READER_NFC_V
                            | NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null);
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (nfc != null) nfc.disableReaderMode(this);
    }

    @Override
    public void onTagDiscovered(Tag tag) {
        byte[] id = tag.getId();
        StringBuilder d = new StringBuilder();
        d.append("Tecnologias: ").append(Arrays.toString(tag.getTechList())).append("\n\n");
        d.append("UID (hex): ").append(hex(id)).append("\n");
        byte[] rev = reverse(id);
        d.append("UID (hex invertido): ").append(hex(rev)).append("\n");
        String decBE = new BigInteger(1, id).toString();
        String decLE = new BigInteger(1, rev).toString();
        d.append("UID decimal: ").append(decBE).append("\n");
        d.append("UID decimal (invertido): ").append(decLE).append("\n");

        String matricula = null;

        // 1) NDEF (texto gravado no cartão)
        try {
            Ndef ndef = Ndef.get(tag);
            if (ndef != null) {
                ndef.connect();
                NdefMessage m = ndef.getNdefMessage();
                ndef.close();
                if (m != null) {
                    d.append("\nNDEF:\n");
                    for (NdefRecord r : m.getRecords()) {
                        String t = decodeText(r);
                        d.append(" - ").append(t).append("\n");
                        if (matricula == null && t != null && !t.isEmpty()) matricula = t;
                    }
                }
            }
        } catch (Exception e) {
            d.append("\nNDEF erro: ").append(e.getMessage()).append("\n");
        }

        // 2) Mifare Classic com chave padrão (se o celular suportar)
        try {
            MifareClassic mc = MifareClassic.get(tag);
            if (mc != null) {
                mc.connect();
                d.append("\nMifare Classic (chave padrão FFFFFFFFFFFF):\n");
                int sectors = Math.min(mc.getSectorCount(), 5);
                for (int s = 0; s < sectors; s++) {
                    boolean ok = mc.authenticateSectorWithKeyA(s, MifareClassic.KEY_DEFAULT);
                    if (!ok) { d.append(" setor ").append(s).append(": chave negada\n"); continue; }
                    int first = mc.sectorToBlock(s);
                    for (int i = 0; i < mc.getBlockCountInSector(s) - 1; i++) {
                        byte[] bl = mc.readBlock(first + i);
                        d.append(" bloco ").append(first + i).append(": ").append(hex(bl))
                                .append("  |  ").append(ascii(bl)).append("\n");
                    }
                }
                mc.close();
            }
        } catch (Exception e) {
            d.append("\nMifare erro: ").append(e.getMessage()).append("\n");
        }

        // Por padrão, mostra o UID decimal como "matrícula" se nada melhor foi achado
        final String mat = matricula != null ? matricula : decBE;
        final String det = d.toString();
        runOnUiThread(() -> {
            tvMatricula.setText(mat);
            tvDetalhes.setText(det);
        });
    }

    private static String decodeText(NdefRecord r) {
        try {
            byte[] pl = r.getPayload();
            if (r.getTnf() == NdefRecord.TNF_WELL_KNOWN && Arrays.equals(r.getType(), NdefRecord.RTD_TEXT)) {
                int lang = pl[0] & 0x3F;
                return new String(pl, lang + 1, pl.length - lang - 1, Charset.forName("UTF-8"));
            }
            return new String(pl, Charset.forName("UTF-8"));
        } catch (Exception e) { return "(ilegível)"; }
    }

    private static byte[] reverse(byte[] a) {
        byte[] r = new byte[a.length];
        for (int i = 0; i < a.length; i++) r[i] = a[a.length - 1 - i];
        return r;
    }

    private static String hex(byte[] a) {
        StringBuilder sb = new StringBuilder();
        for (byte x : a) sb.append(String.format("%02X", x));
        return sb.toString();
    }

    private static String ascii(byte[] a) {
        StringBuilder sb = new StringBuilder();
        for (byte x : a) sb.append(x >= 32 && x < 127 ? (char) x : '.');
        return sb.toString();
    }
}
