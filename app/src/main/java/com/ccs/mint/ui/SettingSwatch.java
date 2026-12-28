package com.ccs.mint.ui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.view.View;

import com.google.android.material.color.MaterialColors;

import static com.google.android.material.R.attr.colorOutlineVariant;

/** Small, density-independent samples for the theme and accent pickers. */
@android.annotation.SuppressLint("ViewConstructor") // Built from the user's palette, never inflated.
final class SettingSwatch extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final float unit;
    private final int theme, color, outline;

    SettingSwatch(Context context, int theme, int color, boolean selected) {
        super(context);
        this.theme = theme;
        this.color = color;
        outline = MaterialColors.getColor(this, colorOutlineVariant);
        unit = getResources().getDisplayMetrics().density;
        setSelected(selected);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
    }

    @Override protected void onDraw(Canvas canvas) {
        float width = getWidth() / unit;
        canvas.scale(unit, unit);
        if (theme < 0) {
            paint.setColor(color);
            if (isSelected()) {
                paint.setStyle(Paint.Style.STROKE);
                paint.setStrokeWidth(2);
                canvas.drawCircle(width / 2, 26, 21, paint);
            }
            paint.setStyle(Paint.Style.FILL);
            canvas.drawCircle(width / 2, 26, 17, paint);
            return;
        }
        paint.setStyle(Paint.Style.FILL);
        sample(canvas, width, theme);
        if (theme == UiSettings.SYSTEM) {
            canvas.save();
            canvas.clipRect(width / 2, 0, width, 60);
            sample(canvas, width, UiSettings.DARK);
            canvas.restore();
        }
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeWidth(isSelected() ? 2.5f : 1);
        paint.setColor(isSelected() ? color : outline);
        canvas.drawRoundRect(2, 2, width - 2, 58, 12, 12, paint);
    }

    private void sample(Canvas canvas, float width, int mode) {
        boolean light = mode == UiSettings.SYSTEM || mode == UiSettings.LIGHT;
        paint.setColor(light ? 0xfffafcfb : mode == UiSettings.OLED ? 0xff000000 : 0xff222824);
        canvas.drawRoundRect(2, 2, width - 2, 58, 12, 12, paint);
        paint.setColor(color);
        canvas.drawRoundRect(12, 13, width * .63f, 20, 4, 4, paint);
        paint.setColor(light ? 0xffaab6ae : 0xff86938b);
        canvas.drawRoundRect(12, 29, width - 12, 33, 2, 2, paint);
        canvas.drawRoundRect(12, 41, width * .56f, 45, 2, 2, paint);
    }
}
