package com.maskcrypt;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public final class FileCrypto {
    public static final String ENCRYPTED_EXTENSION = ".mcrypt";

    private static final byte[] MAGIC = {'M', 'A', 'S', 'K', 'C', 'R', 'Y', 'P'};
    private static final int VERSION = 1;
    private static final int FLAG_PASSWORD = 1;
    private static final int SALT_LENGTH = 16;
    private static final int IV_LENGTH = 12;
    private static final int TAG_LENGTH = 16;
    private static final int CHUNK_SIZE = 1024 * 1024;
    private static final int KEY_LENGTH = 256;
    private static final int PBKDF2_ITERATIONS = 210_000;
    private static final int END_MARKER = -1;
    private static final String NO_PASSWORD_SECRET = "MaskCrypt public no-password mode v1";
    private static final SecureRandom RANDOM = new SecureRandom();

    private FileCrypto() {
    }

    public static final class Metadata {
        private final String originalName;
        private final boolean passwordProtected;

        private Metadata(String originalName, boolean passwordProtected) {
            this.originalName = originalName;
            this.passwordProtected = passwordProtected;
        }

        public String getOriginalName() {
            return originalName;
        }

        public boolean isPasswordProtected() {
            return passwordProtected;
        }
    }

    public static class CryptoException extends Exception {
        public CryptoException(String message) {
            super(message);
        }

        public CryptoException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private static final class Header {
        private final Metadata metadata;
        private final byte[] salt;
        private final byte[] baseIv;
        private final byte[] encoded;

        private Header(Metadata metadata, byte[] salt, byte[] baseIv, byte[] encoded) {
            this.metadata = metadata;
            this.salt = salt;
            this.baseIv = baseIv;
            this.encoded = encoded;
        }
    }

    public static String encryptedName(String originalName) {
        int dot = originalName.lastIndexOf('.');
        String baseName = dot > 0 ? originalName.substring(0, dot) : originalName;
        return baseName + ENCRYPTED_EXTENSION;
    }

    public static Metadata readMetadata(InputStream input) throws IOException, CryptoException {
        return readHeader(input).metadata;
    }

    public static void encrypt(
            InputStream input,
            OutputStream output,
            String originalName,
            char[] password
    ) throws IOException, CryptoException {
        validateOriginalName(originalName);
        boolean usePassword = password != null && password.length > 0;
        byte[] salt = new byte[SALT_LENGTH];
        byte[] baseIv = new byte[IV_LENGTH];
        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(baseIv);
        byte[] header = createHeader(originalName, usePassword, salt, baseIv);
        SecretKeySpec key = deriveKey(password, salt);

        try {
            DataOutputStream dataOutput = new DataOutputStream(output);
            dataOutput.write(header);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            byte[] plainChunk = new byte[CHUNK_SIZE];
            long chunkIndex = 0;
            long totalBytes = 0;

            while (true) {
                int count = readChunk(input, plainChunk);
                if (count == 0) {
                    break;
                }
                initCipher(cipher, Cipher.ENCRYPT_MODE, key, baseIv, chunkIndex);
                cipher.updateAAD(header);
                cipher.updateAAD(longBytes(chunkIndex));
                byte[] encryptedChunk = cipher.doFinal(plainChunk, 0, count);
                dataOutput.writeInt(encryptedChunk.length);
                dataOutput.write(encryptedChunk);
                totalBytes = Math.addExact(totalBytes, count);
                chunkIndex = Math.incrementExact(chunkIndex);
            }

            initCipher(cipher, Cipher.ENCRYPT_MODE, key, baseIv, END_MARKER);
            cipher.updateAAD(header);
            cipher.updateAAD(summaryBytes(chunkIndex, totalBytes));
            byte[] finalTag = cipher.doFinal();
            dataOutput.writeInt(END_MARKER);
            dataOutput.write(finalTag);
            dataOutput.flush();
            Arrays.fill(plainChunk, (byte) 0);
        } catch (GeneralSecurityException | ArithmeticException e) {
            throw new CryptoException("加密失败，请重试", e);
        }
    }

    public static Metadata decrypt(
            InputStream input,
            OutputStream output,
            char[] password
    ) throws IOException, CryptoException {
        Header header = readHeader(input);
        if (header.metadata.isPasswordProtected() && (password == null || password.length == 0)) {
            throw new CryptoException("此文件需要密码");
        }
        SecretKeySpec key = deriveKey(password, header.salt);

        try {
            DataInputStream dataInput = new DataInputStream(input);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            long chunkIndex = 0;
            long totalBytes = 0;

            while (true) {
                final int recordLength;
                try {
                    recordLength = dataInput.readInt();
                } catch (EOFException e) {
                    throw new CryptoException("文件不完整，无法解密", e);
                }

                if (recordLength == END_MARKER) {
                    byte[] finalTag = new byte[TAG_LENGTH];
                    dataInput.readFully(finalTag);
                    initCipher(cipher, Cipher.DECRYPT_MODE, key, header.baseIv, END_MARKER);
                    cipher.updateAAD(header.encoded);
                    cipher.updateAAD(summaryBytes(chunkIndex, totalBytes));
                    cipher.doFinal(finalTag);
                    if (input.read() != -1) {
                        throw new CryptoException("加密文件末尾含有无效数据");
                    }
                    output.flush();
                    return header.metadata;
                }

                if (recordLength < TAG_LENGTH || recordLength > CHUNK_SIZE + TAG_LENGTH) {
                    throw new CryptoException("加密文件格式无效");
                }
                byte[] encryptedChunk = new byte[recordLength];
                dataInput.readFully(encryptedChunk);
                initCipher(cipher, Cipher.DECRYPT_MODE, key, header.baseIv, chunkIndex);
                cipher.updateAAD(header.encoded);
                cipher.updateAAD(longBytes(chunkIndex));
                byte[] plainChunk = cipher.doFinal(encryptedChunk);
                output.write(plainChunk);
                totalBytes = Math.addExact(totalBytes, plainChunk.length);
                chunkIndex = Math.incrementExact(chunkIndex);
                Arrays.fill(plainChunk, (byte) 0);
            }
        } catch (EOFException e) {
            throw new CryptoException("文件不完整，无法解密", e);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("密码错误，或加密文件已损坏", e);
        } catch (ArithmeticException e) {
            throw new CryptoException("文件过大，无法解密", e);
        }
    }

    private static SecretKeySpec deriveKey(char[] password, byte[] salt) throws CryptoException {
        char[] actualPassword = password != null && password.length > 0
                ? password
                : NO_PASSWORD_SECRET.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(actualPassword, salt, PBKDF2_ITERATIONS, KEY_LENGTH);
        byte[] keyBytes = null;
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            keyBytes = factory.generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } catch (GeneralSecurityException e) {
            throw new CryptoException("当前设备不支持所需加密算法", e);
        } finally {
            spec.clearPassword();
            if (keyBytes != null) {
                Arrays.fill(keyBytes, (byte) 0);
            }
            if (actualPassword != password) {
                Arrays.fill(actualPassword, (char) 0);
            }
        }
    }

    private static Header readHeader(InputStream input) throws IOException, CryptoException {
        DataInputStream dataInput = new DataInputStream(input);
        final byte[] magic = new byte[MAGIC.length];
        final int version;
        final int flags;
        final byte[] salt = new byte[SALT_LENGTH];
        final byte[] baseIv = new byte[IV_LENGTH];
        final int chunkSize;
        final int nameLength;
        final byte[] nameBytes;
        try {
            dataInput.readFully(magic);
            version = dataInput.readUnsignedByte();
            flags = dataInput.readUnsignedByte();
            dataInput.readFully(salt);
            dataInput.readFully(baseIv);
            chunkSize = dataInput.readInt();
            nameLength = dataInput.readUnsignedShort();
            nameBytes = new byte[nameLength];
            dataInput.readFully(nameBytes);
        } catch (EOFException e) {
            throw new CryptoException("这不是完整的 MaskCrypt 加密文件", e);
        }

        if (!Arrays.equals(MAGIC, magic) || version != VERSION || chunkSize != CHUNK_SIZE
                || (flags & ~FLAG_PASSWORD) != 0) {
            throw new CryptoException("不是受支持的 MaskCrypt 加密文件");
        }
        String originalName = new String(nameBytes, StandardCharsets.UTF_8);
        validateOriginalName(originalName);
        Metadata metadata = new Metadata(originalName, (flags & FLAG_PASSWORD) != 0);
        return new Header(metadata, salt, baseIv,
                createHeader(originalName, metadata.isPasswordProtected(), salt, baseIv));
    }

    private static byte[] createHeader(
            String originalName,
            boolean usePassword,
            byte[] salt,
            byte[] baseIv
    ) throws IOException, CryptoException {
        byte[] nameBytes = originalName.getBytes(StandardCharsets.UTF_8);
        if (nameBytes.length > 65_535) {
            throw new CryptoException("文件名过长");
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream header = new DataOutputStream(bytes);
        header.write(MAGIC);
        header.writeByte(VERSION);
        header.writeByte(usePassword ? FLAG_PASSWORD : 0);
        header.write(salt);
        header.write(baseIv);
        header.writeInt(CHUNK_SIZE);
        header.writeShort(nameBytes.length);
        header.write(nameBytes);
        header.flush();
        return bytes.toByteArray();
    }

    private static void validateOriginalName(String originalName) throws CryptoException {
        if (originalName == null || originalName.isEmpty()
                || originalName.equals(".") || originalName.equals("..")
                || originalName.indexOf('/') >= 0 || originalName.indexOf('\\') >= 0
                || originalName.indexOf('\0') >= 0) {
            throw new CryptoException("原始文件名无效");
        }
    }

    private static int readChunk(InputStream input, byte[] buffer) throws IOException {
        int offset = 0;
        while (offset < buffer.length) {
            int count = input.read(buffer, offset, buffer.length - offset);
            if (count == -1) {
                break;
            }
            offset += count;
        }
        return offset;
    }

    private static void initCipher(
            Cipher cipher,
            int mode,
            SecretKeySpec key,
            byte[] baseIv,
            long chunkIndex
    ) throws GeneralSecurityException {
        byte[] iv = baseIv.clone();
        for (int i = 0; i < 8; i++) {
            iv[4 + i] ^= (byte) (chunkIndex >>> (56 - i * 8));
        }
        cipher.init(mode, key, new GCMParameterSpec(TAG_LENGTH * 8, iv));
    }

    private static byte[] longBytes(long value) {
        return ByteBuffer.allocate(Long.BYTES).putLong(value).array();
    }

    private static byte[] summaryBytes(long chunkCount, long totalBytes) {
        return ByteBuffer.allocate(Long.BYTES * 2)
                .putLong(chunkCount)
                .putLong(totalBytes)
                .array();
    }
}
