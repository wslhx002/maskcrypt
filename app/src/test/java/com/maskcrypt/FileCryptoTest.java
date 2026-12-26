package com.maskcrypt;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Random;

public class FileCryptoTest {
    @Rule
    public final TemporaryFolder temporaryFolder = new TemporaryFolder();

    @Test
    public void roundTripWithoutPassword() throws Exception {
        byte[] original = randomBytes(2 * 1024 * 1024 + 317);
        byte[] encrypted = encrypt(original, "photo.jpg", null);

        assertFalse(Arrays.equals(original, encrypted));
        assertEquals("photo.mcrypt", FileCrypto.encryptedName("photo.jpg"));
        FileCrypto.Metadata metadata = FileCrypto.readMetadata(new ByteArrayInputStream(encrypted));
        assertEquals("photo.jpg", metadata.getOriginalName());
        assertFalse(metadata.isPasswordProtected());

        ByteArrayOutputStream decrypted = new ByteArrayOutputStream();
        FileCrypto.decrypt(new ByteArrayInputStream(encrypted), decrypted, null);
        assertArrayEquals(original, decrypted.toByteArray());
    }

    @Test
    public void roundTripWithPasswordAndOriginalName() throws Exception {
        byte[] original = "任何文件都可以加密，包含中文文件名。".getBytes(StandardCharsets.UTF_8);
        char[] password = "Correct Horse 电池 Staple".toCharArray();
        byte[] encrypted = encrypt(original, "资料.tar.gz", password);

        FileCrypto.Metadata metadata = FileCrypto.readMetadata(new ByteArrayInputStream(encrypted));
        assertEquals("资料.tar.gz", metadata.getOriginalName());
        assertTrue(metadata.isPasswordProtected());
        assertEquals("资料.tar.mcrypt", FileCrypto.encryptedName(metadata.getOriginalName()));

        ByteArrayOutputStream decrypted = new ByteArrayOutputStream();
        FileCrypto.decrypt(new ByteArrayInputStream(encrypted), decrypted, password);
        assertArrayEquals(original, decrypted.toByteArray());
    }

    @Test
    public void wrongPasswordFailsWithoutRecoveringContent() throws Exception {
        byte[] encrypted = encrypt(randomBytes(2048), "secret.txt", "right-password".toCharArray());
        try {
            FileCrypto.decrypt(
                    new ByteArrayInputStream(encrypted),
                    new ByteArrayOutputStream(),
                    "wrong-password".toCharArray()
            );
            fail("错误密码不应解密成功");
        } catch (FileCrypto.CryptoException expected) {
            assertTrue(expected.getMessage().contains("密码错误"));
        }
    }

    @Test
    public void tamperingAndTruncationAreDetected() throws Exception {
        byte[] original = randomBytes(1024 * 1024 + 19);
        byte[] encrypted = encrypt(original, "video.mp4", "password".toCharArray());

        byte[] changed = encrypted.clone();
        changed[changed.length - 40] ^= 1;
        assertDecryptionFails(changed, "password".toCharArray());
        assertDecryptionFails(Arrays.copyOf(encrypted, encrypted.length - 40), "password".toCharArray());
    }

    @Test
    public void emptyFileAndExtensionReplacementWork() throws Exception {
        byte[] encrypted = encrypt(new byte[0], ".notes", null);
        ByteArrayOutputStream decrypted = new ByteArrayOutputStream();
        FileCrypto.decrypt(new ByteArrayInputStream(encrypted), decrypted, null);
        assertEquals(0, decrypted.size());
        assertEquals(".notes.mcrypt", FileCrypto.encryptedName(".notes"));
        assertEquals("report.mcrypt", FileCrypto.encryptedName("report.txt"));
    }

    @Test
    public void differentRunsProduceDifferentCiphertext() throws Exception {
        byte[] original = randomBytes(128);
        byte[] first = encrypt(original, "same.bin", null);
        byte[] second = encrypt(original, "same.bin", null);
        assertNotEquals(Arrays.toString(first), Arrays.toString(second));
    }

    private byte[] encrypt(byte[] content, String name, char[] password) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        FileCrypto.encrypt(new ByteArrayInputStream(content), output, name, password);
        return output.toByteArray();
    }

    private void assertDecryptionFails(byte[] encrypted, char[] password) throws Exception {
        try {
            FileCrypto.decrypt(new ByteArrayInputStream(encrypted), new ByteArrayOutputStream(), password);
            fail("损坏的文件不应解密成功");
        } catch (FileCrypto.CryptoException expected) {
            // 预期结果：认证或完整性校验失败。
        }
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        new Random(123456789).nextBytes(bytes);
        return bytes;
    }
}
