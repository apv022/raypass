package app.solcrypt;

import android.content.Context;
import android.content.res.XmlResourceParser;
import android.os.Looper;
import android.os.Parcel;
import android.widget.RemoteViews;

/** Emulator shell test of the framework filter, outside the APK and without any vault. */
public final class AutofillUiTest {
    public static void main(String[] args) throws Exception {
        // app_process has no Activity. Bootstrap a framework context only in this test.
        Looper.prepareMainLooper();
        Class<?> thread = Class.forName("android.app.ActivityThread");
        Object system = thread.getMethod("systemMain").invoke(null);
        Context context = (Context) thread.getMethod("getSystemContext").invoke(system);
        RemoteViews row = RaypassAutofillService.presentation(context, "Synthetic", "Detail");
        Parcel parcel = Parcel.obtain();
        try {
            row.writeToParcel(parcel, 0);
            parcel.setDataPosition(0);
            checkLayout(context, RemoteViews.CREATOR.createFromParcel(parcel));
        } catch (AssertionError failure) {
            System.err.println(failure.getMessage());
            System.exit(1);
        } finally {
            parcel.recycle();
        }
        System.out.println("PASS Autofill dropdown RemoteViews filter");
    }

    private static void checkLayout(Context context, RemoteViews row) throws Exception {
        boolean label = false;
        try (XmlResourceParser xml = context.getResources().getLayout(row.getLayoutId())) {
            while (xml.next() != XmlResourceParser.END_DOCUMENT) {
                if (xml.getEventType() != XmlResourceParser.START_TAG) continue;
                Class<?> widget = Class.forName("android.widget." + xml.getName());
                if (!row.onLoadClass(widget)) throw new AssertionError("RemoteViews rejects " + xml.getName());
                for (int i = 0; i < xml.getAttributeCount(); i++) {
                    if (xml.getAttributeNameResource(i) == android.R.attr.id
                            && xml.getAttributeResourceValue(i, 0) == android.R.id.text1) label = true;
                }
            }
        }
        if (!label) throw new AssertionError("Missing dropdown label");
    }
}
