package com.maskcrypt;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ContentResolver;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private static final int REQUEST_ENCRYPT_SOURCE = 1;
    private static final int REQUEST_ENCRYPT_OUTPUT = 2;
    private static final int REQUEST_DECRYPT_SOURCE = 3;
    private static final int REQUEST_DECRYPT_OUTPUT = 4;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private Uri inputUri;
    private Uri outputUri;
    private String inputName;
    private char[] pendingPassword = new char[0];
    private boolean busy;

    private Button encryptButton;
    private Button decryptButton;
    private ProgressBar progress;
    private TextView status;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        encryptButton = findViewById(R.id.encrypt_button);
        decryptButton = findViewById(R.id.decrypt_button);
        progress = findViewById(R.id.progress);
        status = findViewById(R.id.status);
        encryptButton.setOnClickListener(v -> selectFile(REQUEST_ENCRYPT_SOURCE));
        decryptButton.setOnClickListener(v -> selectFile(REQUEST_DECRYPT_SOURCE));
    }

    private void selectFile(int requestCode) {
        if (busy) {
            return;
        }
        clearPendingPassword();
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, requestCode);
    }

    private void createOutput(int requestCode, String suggestedName) {
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/octet-stream");
        intent.putExtra(Intent.EXTRA_TITLE, suggestedName);
        startActivityForResult(intent, requestCode);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null || data.getData() == null) {
            clearPendingPassword();
            return;
        }
        Uri uri = data.getData();
        if (requestCode == REQUEST_ENCRYPT_SOURCE) {
            inputUri = uri;
            inputName = queryDisplayName(uri);
            showEncryptDialog();
        } else if (requestCode == REQUEST_ENCRYPT_OUTPUT) {
            outputUri = uri;
            processFile(true);
        } else if (requestCode == REQUEST_DECRYPT_SOURCE) {
            readEncryptedMetadata(uri);
        } else if (requestCode == REQUEST_DECRYPT_OUTPUT) {
            outputUri = uri;
            processFile(false);
        }
    }

    private void showEncryptDialog() {
        LinearLayout content = dialogContent();
        TextView description = new TextView(this);
        description.setText("将加密：" + inputName);
        description.setTextSize(16);
        content.addView(description);

        CheckBox passwordEnabled = new CheckBox(this);
        passwordEnabled.setText("启用加密密码");
        passwordEnabled.setTextSize(16);
        content.addView(passwordEnabled);

        EditText password = passwordInput("输入密码");
        EditText confirmation = passwordInput("再次输入密码");
        content.addView(password);
        content.addView(confirmation);
        password.setVisibility(View.GONE);
        confirmation.setVisibility(View.GONE);
        passwordEnabled.setOnCheckedChangeListener((button, checked) -> {
            password.setVisibility(checked ? View.VISIBLE : View.GONE);
            confirmation.setVisibility(checked ? View.VISIBLE : View.GONE);
        });

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("加密文件")
                .setView(content)
                .setNegativeButton("取消", null)
                .setPositiveButton("选择保存位置", null)
                .create();
        dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    char[] entered = readChars(password);
                    char[] confirmed = readChars(confirmation);
                    try {
                        if (passwordEnabled.isChecked() && entered.length == 0) {
                            password.setError("请输入密码");
                            return;
                        }
                        if (passwordEnabled.isChecked() && !Arrays.equals(entered, confirmed)) {
                            confirmation.setError("两次输入的密码不一致");
                            return;
                        }
                        clearPendingPassword();
                        pendingPassword = passwordEnabled.isChecked()
                                ? entered.clone()
                                : new char[0];
                        password.getText().clear();
                        confirmation.getText().clear();
                        dialog.dismiss();
                        createOutput(REQUEST_ENCRYPT_OUTPUT, FileCrypto.encryptedName(inputName));
                    } finally {
                        Arrays.fill(entered, (char) 0);
                        Arrays.fill(confirmed, (char) 0);
                    }
                }));
        dialog.show();
    }

    private void readEncryptedMetadata(Uri uri) {
        setBusy(true, "正在读取加密文件信息…");
        executor.execute(() -> {
            try {
                InputStream rawInput = getContentResolver().openInputStream(uri);
                if (rawInput == null) {
                    throw new IOException("无法打开所选文件");
                }
                FileCrypto.Metadata metadata;
                try (InputStream input = new BufferedInputStream(rawInput)) {
                    metadata = FileCrypto.readMetadata(input);
                }
                runOnUiThread(() -> {
                    if (isDestroyed()) {
                        return;
                    }
                    inputUri = uri;
                    inputName = queryDisplayName(uri);
                    setBusy(false, "已选择：" + inputName);
                    showDecryptDialog(metadata);
                });
            } catch (Exception e) {
                showFailure("无法读取加密文件", friendlyMessage(e));
            }
        });
    }

    private void showDecryptDialog(FileCrypto.Metadata metadata) {
        LinearLayout content = dialogContent();
        TextView description = new TextView(this);
        description.setText("将恢复为：" + metadata.getOriginalName());
        description.setTextSize(16);
        content.addView(description);

        EditText password = passwordInput("输入解密密码");
        if (metadata.isPasswordProtected()) {
            content.addView(password);
        } else {
            TextView noPassword = new TextView(this);
            noPassword.setText("此文件未设置密码，可直接恢复。");
            noPassword.setPadding(0, dp(12), 0, 0);
            content.addView(noPassword);
        }

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("解密文件")
                .setView(content)
                .setNegativeButton("取消", null)
                .setPositiveButton("选择保存位置", null)
                .create();
        dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    char[] entered = readChars(password);
                    try {
                        if (metadata.isPasswordProtected() && entered.length == 0) {
                            password.setError("请输入解密密码");
                            return;
                        }
                        clearPendingPassword();
                        pendingPassword = entered.clone();
                        password.getText().clear();
                        dialog.dismiss();
                        createOutput(REQUEST_DECRYPT_OUTPUT, metadata.getOriginalName());
                    } finally {
                        Arrays.fill(entered, (char) 0);
                    }
                }));
        dialog.show();
    }

    private void processFile(boolean encrypt) {
        final char[] password = pendingPassword;
        pendingPassword = new char[0];
        setBusy(true, encrypt ? "正在加密，请勿关闭应用…" : "正在解密，请勿关闭应用…");
        executor.execute(() -> {
            String resultName = queryDisplayName(outputUri);
            try {
                ContentResolver resolver = getContentResolver();
                InputStream rawInput = resolver.openInputStream(inputUri);
                OutputStream rawOutput = resolver.openOutputStream(outputUri, "wt");
                if (rawInput == null || rawOutput == null) {
                    throw new IOException("无法打开所选文件");
                }
                try (InputStream input = new BufferedInputStream(rawInput);
                     OutputStream output = new BufferedOutputStream(rawOutput)) {
                    if (encrypt) {
                        FileCrypto.encrypt(input, output, inputName, password);
                    } else {
                        FileCrypto.Metadata metadata = FileCrypto.decrypt(input, output, password);
                        resultName = metadata.getOriginalName();
                    }
                }
                String message = (encrypt ? "加密完成" : "解密完成") + "\n已保存为：" + resultName
                        + "\n原文件未删除";
                runOnUiThread(() -> {
                    if (isDestroyed()) {
                        return;
                    }
                    setBusy(false, message);
                    status.setTextColor(getColor(R.color.success));
                    Toast.makeText(this, encrypt ? "加密完成" : "解密完成", Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                deleteIncompleteOutput();
                showFailure(encrypt ? "加密失败" : "解密失败", friendlyMessage(e));
            } finally {
                Arrays.fill(password, (char) 0);
            }
        });
    }

    private LinearLayout dialogContent() {
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(24), dp(8), dp(24), 0);
        return content;
    }

    private EditText passwordInput(String hint) {
        EditText input = new EditText(this);
        input.setHint(hint);
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        return input;
    }

    private static char[] readChars(EditText input) {
        char[] chars = new char[input.length()];
        input.getText().getChars(0, input.length(), chars, 0);
        return chars;
    }

    private String queryDisplayName(Uri uri) {
        try (Cursor cursor = getContentResolver().query(
                uri,
                new String[]{OpenableColumns.DISPLAY_NAME},
                null,
                null,
                null
        )) {
            if (cursor != null && cursor.moveToFirst()) {
                int column = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (column >= 0) {
                    String name = cursor.getString(column);
                    if (name != null && !name.isEmpty()) {
                        return name;
                    }
                }
            }
        } catch (Exception ignored) {
            // 某些文件提供方不支持名称查询，使用 URI 末尾作为备用名称。
        }
        String fallback = uri.getLastPathSegment();
        return fallback == null || fallback.isEmpty() ? "未命名文件" : fallback;
    }

    private void setBusy(boolean value, String message) {
        busy = value;
        encryptButton.setEnabled(!value);
        decryptButton.setEnabled(!value);
        progress.setVisibility(value ? View.VISIBLE : View.GONE);
        status.setTextColor(getColor(R.color.secondary_text));
        status.setText(message);
    }

    private void showFailure(String title, String message) {
        runOnUiThread(() -> {
            if (isDestroyed()) {
                return;
            }
            setBusy(false, title + "\n" + message);
            status.setTextColor(getColor(R.color.error));
            new AlertDialog.Builder(this)
                    .setTitle(title)
                    .setMessage(message)
                    .setPositiveButton("知道了", null)
                    .show();
        });
    }

    private String friendlyMessage(Exception error) {
        if (error instanceof FileCrypto.CryptoException) {
            return error.getMessage();
        }
        return "无法读取或写入文件，请检查文件是否可用及存储空间是否充足";
    }

    private void deleteIncompleteOutput() {
        if (outputUri == null) {
            return;
        }
        try {
            DocumentsContract.deleteDocument(getContentResolver(), outputUri);
        } catch (Exception ignored) {
            // 尽力删除失败操作留下的不完整文件。
        }
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void clearPendingPassword() {
        Arrays.fill(pendingPassword, (char) 0);
        pendingPassword = new char[0];
    }

    @Override
    protected void onDestroy() {
        clearPendingPassword();
        executor.shutdownNow();
        super.onDestroy();
    }
}
