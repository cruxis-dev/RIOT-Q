package dev.staticriot.riotq.v07;

import dev.staticriot.riotq.v05.SpreadSignature;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Research-only, finite-capacity stateful signature wallet. Never store real funds.
 * Local state is not rollback resistant; checkpoint mode requires an independently durable CAS. */
public final class MerkleWallet implements AutoCloseable {
    private static final byte[] DOMAIN={0x52,0x51,0x57,0x31}; // RQW1
    // Serialize local journal access across all instances, in addition to the OS lock.
    // Some platforms release process-wide locks when any channel for that file closes.
    private static final Object JOURNAL_GUARD=new Object();
    private static final int WIDTH=48, RECORD=4+WIDTH, MIN_H=1, MAX_H=8;
    private static final SpreadSignature.Profile PROFILE=SpreadSignature.Profile.BPG384_WIDE;
    private static final int PK=PROFILE.publicKeyBytes(), SIG=PROFILE.signatureBytes();
    public static final int PUBLIC_KEY_BYTES=5+WIDTH;
    public static final int MAX_MESSAGE_BYTES=1_048_576;
    private final Path directory;
    private final int height, capacity;
    private final boolean checkpointRequired;
    private final byte[] seed, publicKey;
    private final byte[][][] levels;
    private boolean closed;

    /** Implementations must atomically and durably reserve expectedIndex before returning.
     * Maintain state independently of the wallet, shared by every clone and process.
     * Unknown wallet IDs must fail closed, not silently initialize to zero.
     * Callbacks must not re-enter wallet operations. */
    public interface Checkpoint {
        int nextIndex(byte[] walletPublicKey) throws IOException;
        void reserve(byte[] walletPublicKey, int expectedIndex) throws IOException;
    }
    private MerkleWallet(Path directory,int height,boolean checkpointRequired,byte[] seed) {
        this(directory,height,checkpointRequired,seed,null);
    }
    private MerkleWallet(Path directory,int height,boolean checkpointRequired,byte[] seed,byte[][][] cached) {
        this.directory=directory;this.height=height;capacity=1<<height;
        this.checkpointRequired=checkpointRequired;this.seed=seed.clone();
        levels=new byte[height+1][][];
        try {
            if(cached!=null){
                for(int h=0;h<=height;h++)levels[h]=cached[h];
                for(int h=1;h<=height;h++)for(int i=0;i<levels[h].length;i++)
                    if(!MessageDigest.isEqual(levels[h][i],nodeHash(height,h,i,levels[h-1][2*i],levels[h-1][2*i+1])))
                        throw new IllegalArgumentException("invalid cached tree");
            }else{
            levels[0]=new byte[capacity][];
            for(int i=0;i<capacity;i++){
                var key=leafKey(i);
                try{levels[0][i]=leafHash(height,i,key.publicKey());}finally{key.destroy();}
            }
            for(int h=1;h<=height;h++){
                levels[h]=new byte[capacity>>>h][];
                for(int i=0;i<levels[h].length;i++)levels[h][i]=nodeHash(height,h,i,levels[h-1][2*i],levels[h-1][2*i+1]);
            }
            }
            publicKey=ByteBuffer.allocate(PUBLIC_KEY_BYTES).put(DOMAIN).put((byte)height).put(levels[height][0]).array();
        } catch(RuntimeException | Error e){Arrays.fill(this.seed,(byte)0);throw e;}
    }
    /** Creates a new directory only. Checkpoint enrollment is separate and must precede signing. */
    public static MerkleWallet create(Path directory,int height,boolean checkpointRequired) throws IOException {
        Objects.requireNonNull(directory);validateHeight(height);
        Path dir=directory.toAbsolutePath().normalize();
        Files.createDirectory(dir); // never overwrite existing state
        byte[] seed=new byte[WIDTH];new SecureRandom().nextBytes(seed);
        MerkleWallet w=null;
        try {
            w=new MerkleWallet(dir,height,checkpointRequired,seed);
            byte[] metadata=ByteBuffer.allocate(6+2*WIDTH).put(DOMAIN).put((byte)height).put((byte)(checkpointRequired?1:0)).put(seed).put(w.levels[height][0]).array();
            try{writeNew(dir.resolve("wallet.bin"),metadata);}finally{Arrays.fill(metadata,(byte)0);}
            writeNew(dir.resolve("state.log"),w.recordMac(0,-1));
            return w;
        }catch(IOException | RuntimeException | Error e){if(w!=null)w.close();throw e;}
        finally{Arrays.fill(seed,(byte)0);}
    }
    public static MerkleWallet open(Path directory) throws IOException {
        Path dir=Objects.requireNonNull(directory).toAbsolutePath().normalize();
        if(Files.exists(dir.resolve("wallet.enc")))throw new IOException("encrypted wallet requires openEncrypted");
        Path path=dir.resolve("wallet.bin");
        if(Files.size(path)!=6+2*WIDTH)throw new IOException("invalid wallet metadata size");
        byte[] data=Files.readAllBytes(path), seed=new byte[WIDTH];
        MerkleWallet w=null;
        try{
            if(data.length!=6+2*WIDTH || !Arrays.equals(Arrays.copyOf(data,4),DOMAIN))throw new IOException("invalid wallet metadata");
            int h=data[4]&255,mode=data[5]&255;
            if(h<MIN_H||h>MAX_H||mode>1)throw new IOException("invalid wallet parameters");
            System.arraycopy(data,6,seed,0,WIDTH);
            w=new MerkleWallet(dir,h,mode==1,seed);
            if(!MessageDigest.isEqual(Arrays.copyOfRange(data,6+WIDTH,data.length),w.levels[h][0]))throw new IOException("wallet root mismatch");
            // Validate the local journal immediately; no implicit recovery or recreation.
            synchronized(JOURNAL_GUARD){try(FileChannel c=w.journal();FileLock lock=lock(c)){w.readState(c);}}
            return w;
        }catch(IOException | RuntimeException | Error e){if(w!=null)w.close();throw e;}
        finally{Arrays.fill(seed,(byte)0);Arrays.fill(data,(byte)0);}
    }
    // Encrypted format is separate from RQW1 legacy plaintext storage. No migration or fallback.
    private static final int ENC_MAGIC=0x52514531, KDF_ITERATIONS=600_000, ENC_HEADER=4+1+1+16+12;
    private static int encryptedPayloadBytes(int h){return WIDTH+(2*(1<<h)-1)*WIDTH;}
    private static void validatePassword(char[] password){
        if(password==null||password.length<12||password.length>1024)throw new IllegalArgumentException("password length must be 12..1024 characters");
    }
    private static byte[] crypt(int mode,char[] password,byte[] header,byte[] input)throws IOException{
        PBEKeySpec spec=new PBEKeySpec(password,Arrays.copyOfRange(header,6,22),KDF_ITERATIONS,256);
        byte[] key=null;
        try{
            key=SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,header,22,12));
            cipher.updateAAD(header);return cipher.doFinal(input);
        }catch(GeneralSecurityException e){throw new IOException("encrypted wallet authentication or cipher failure",e);}
        finally{spec.clearPassword();if(key!=null)Arrays.fill(key,(byte)0);}
    }
    /** New research wallet only. Password is caller-owned; clear it after use. */
    public static MerkleWallet createEncrypted(Path directory,int height,boolean checkpointRequired,char[] password)throws IOException{
        validateHeight(height);validatePassword(password);
        Path dir=Objects.requireNonNull(directory).toAbsolutePath().normalize();Files.createDirectory(dir);
        byte[] seed=new byte[WIDTH], plain=null;SecureRandom random=new SecureRandom();random.nextBytes(seed);
        MerkleWallet w=null;
        try{
            w=new MerkleWallet(dir,height,checkpointRequired,seed);
            byte[] saltNonce=new byte[28];random.nextBytes(saltNonce);
            byte[] header=ByteBuffer.allocate(ENC_HEADER).putInt(ENC_MAGIC).put((byte)height).put((byte)(checkpointRequired?1:0)).put(saltNonce).array();
            plain=new byte[encryptedPayloadBytes(height)];ByteBuffer payload=ByteBuffer.wrap(plain).put(seed);
            for(byte[][] level:w.levels)for(byte[] node:level)payload.put(node);
            byte[] sealed=crypt(Cipher.ENCRYPT_MODE,password,header,plain);
            writeNew(dir.resolve("wallet.enc"),ByteBuffer.allocate(header.length+sealed.length).put(header).put(sealed).array());
            writeNew(dir.resolve("state.log"),w.recordMac(0,-1));return w;
        }catch(IOException|RuntimeException|Error e){if(w!=null)w.close();throw e;}
        finally{Arrays.fill(seed,(byte)0);if(plain!=null)Arrays.fill(plain,(byte)0);}
    }
    /** Authenticated cached tree; never rebuild or silently fall back on failure. */
    public static MerkleWallet openEncrypted(Path directory,char[] password)throws IOException{
        validatePassword(password);Path dir=Objects.requireNonNull(directory).toAbsolutePath().normalize();
        Path file=dir.resolve("wallet.enc");
        if(Files.exists(dir.resolve("wallet.bin")))throw new IOException("ambiguous wallet metadata");
        long length=Files.size(file);if(length<ENC_HEADER+16||length>ENC_HEADER+encryptedPayloadBytes(MAX_H)+16)throw new IOException("encrypted wallet size");
        byte[] data=Files.readAllBytes(file),plain=null,seed=new byte[WIDTH];MerkleWallet w=null;
        try{
            if(data.length!=length)throw new IOException("encrypted wallet changed");
            ByteBuffer input=ByteBuffer.wrap(data);if(input.getInt()!=ENC_MAGIC)throw new IOException("encrypted wallet magic");
            int h=input.get()&255,mode=input.get()&255;
            if(h<MIN_H||h>MAX_H||mode>1||data.length!=ENC_HEADER+encryptedPayloadBytes(h)+16)throw new IOException("encrypted wallet parameters");
            plain=crypt(Cipher.DECRYPT_MODE,password,Arrays.copyOf(data,ENC_HEADER),Arrays.copyOfRange(data,ENC_HEADER,data.length));
            ByteBuffer payload=ByteBuffer.wrap(plain);payload.get(seed);byte[][][] cache=new byte[h+1][][];
            for(int level=0;level<=h;level++){cache[level]=new byte[1<<(h-level)][WIDTH];for(byte[] node:cache[level])payload.get(node);}
            w=new MerkleWallet(dir,h,mode==1,seed,cache);
            synchronized(JOURNAL_GUARD){try(FileChannel c=w.journal();FileLock lock=lock(c)){w.readState(c);}}
            return w;
        }catch(IOException|RuntimeException|Error e){if(w!=null)w.close();throw e;}
        finally{Arrays.fill(seed,(byte)0);if(plain!=null)Arrays.fill(plain,(byte)0);}
    }
    public byte[] publicKey(){return publicKey.clone();}
    public int capacity(){return capacity;}
    public boolean checkpointRequired(){return checkpointRequired;}
    public static int signatureBytes(int height){validateHeight(height);return 4+PK+SIG+WIDTH*height;}
    public synchronized int nextIndex(Checkpoint checkpoint) throws IOException {
        ensureOpen();validateMode(checkpoint);
        synchronized(JOURNAL_GUARD){try(FileChannel c=journal();FileLock lock=lock(c)){int i=readState(c);checkExternal(checkpoint,i);return i;}}
    }
    /** Reserve first, sign second. No signature escapes a failed state update. */
    public synchronized byte[] sign(byte[] message,Checkpoint checkpoint) throws IOException {
        ensureOpen();validateMode(checkpoint);validateMessage(message);
        byte[] snapshot=message.clone();
        try { synchronized(JOURNAL_GUARD){try(FileChannel c=journal();FileLock lock=lock(c)){
            int i=readState(c);checkExternal(checkpoint,i);
            if(i>=capacity)throw new IOException("wallet exhausted");
            ByteBuffer record=ByteBuffer.allocate(RECORD).putInt(i).put(recordMac(1,i));record.flip();
            c.position(c.size());while(record.hasRemaining())c.write(record);
            c.force(true); // mark consumed before any signature is computed/exported
            if(checkpoint!=null)checkpoint.reserve(publicKey(),i); // CAS; failure burns index and returns no signature
            var key=leafKey(i);
            try{
                byte[] pk=key.publicKey();
                if(!MessageDigest.isEqual(leafHash(height,i,pk),levels[0][i]))throw new IOException("derived leaf mismatch");
                byte[] sig=key.sign(boundMessage(publicKey,i,snapshot));
                ByteBuffer out=ByteBuffer.allocate(signatureBytes(height)).putInt(i).put(pk).put(sig);
                for(int h=0;h<height;h++)out.put(levels[h][(i>>>h)^1]);
                byte[] result=out.array();
                if(!verify(publicKey,snapshot,result))throw new IOException("self-verification failed; index consumed");
                return result;
            }finally{key.destroy();}
        }}}finally{Arrays.fill(snapshot,(byte)0);}
    }
    public static boolean verify(byte[] publicKey,byte[] message,byte[] signature){
        if(publicKey==null||publicKey.length!=PUBLIC_KEY_BYTES||message==null||message.length>MAX_MESSAGE_BYTES||signature==null)return false;
        byte[] root=publicKey.clone();
        if(!Arrays.equals(Arrays.copyOf(root,4),DOMAIN))return false;
        int height=root[4]&255;
        if(height<MIN_H||height>MAX_H||signature.length!=signatureBytes(height))return false;
        byte[] msg=message.clone();ByteBuffer in=ByteBuffer.wrap(signature.clone());int i=in.getInt();
        if(i<0||i>=(1<<height))return false;
        byte[] pk=new byte[PK],sig=new byte[SIG];in.get(pk);in.get(sig);
        byte[] hash=leafHash(height,i,pk);
        for(int h=0;h<height;h++){
            byte[] sibling=new byte[WIDTH];in.get(sibling);
            hash=((i>>>h)&1)==0?nodeHash(height,h+1,i>>>(h+1),hash,sibling):nodeHash(height,h+1,i>>>(h+1),sibling,hash);
        }
        return MessageDigest.isEqual(hash,Arrays.copyOfRange(root,5,root.length)) && SpreadSignature.verify(PROFILE,pk,boundMessage(root,i,msg),sig);
    }
    /** Extract untrusted index only; verify before relying on it. */
    public static int signatureIndex(byte[] signature){if(signature==null||signature.length<4)throw new IllegalArgumentException("signature");return ByteBuffer.wrap(signature).getInt();}
    private static byte[] boundMessage(byte[] root,int index,byte[] message){return ByteBuffer.allocate(4+1+root.length+4+4+message.length).put(DOMAIN).put((byte)3).put(root).putInt(index).putInt(message.length).put(message).array();}
    private SpreadSignature.OneTimeKey leafKey(int i){
        byte[] derived=mac(seed,ByteBuffer.allocate(4+1+1+4).put(DOMAIN).put((byte)4).put((byte)height).putInt(i).array());
        try{return SpreadSignature.deriveForResearch(PROFILE,derived);}finally{Arrays.fill(derived,(byte)0);}
    }
    private static byte[] leafHash(int height,int index,byte[] pk){return hash(ByteBuffer.allocate(4+1+1+4+pk.length).put(DOMAIN).put((byte)1).put((byte)height).putInt(index).put(pk).array());}
    private static byte[] nodeHash(int height,int level,int index,byte[] left,byte[] right){return hash(ByteBuffer.allocate(4+1+1+1+4+2*WIDTH).put(DOMAIN).put((byte)2).put((byte)height).put((byte)level).putInt(index).put(left).put(right).array());}
    private byte[] recordMac(int tag,int i){return mac(seed,ByteBuffer.allocate(4+1+1+PUBLIC_KEY_BYTES+4).put(DOMAIN).put((byte)(5+tag)).put((byte)(checkpointRequired?1:0)).put(publicKey).putInt(i).array());}
    private int readState(FileChannel c)throws IOException{
        long length=c.size();if(length<WIDTH||(length-WIDTH)%RECORD!=0||length>WIDTH+(long)capacity*RECORD)throw new IOException("invalid or partial journal");
        ByteBuffer data=ByteBuffer.allocate((int)length);c.position(0);
        while(data.hasRemaining())if(c.read(data)<0)throw new IOException("truncated journal");data.flip();
        byte[] tag=new byte[WIDTH];data.get(tag);
        if(!MessageDigest.isEqual(tag,recordMac(0,-1)))throw new IOException("journal header authentication failed");
        int i=0;while(data.hasRemaining()){
            if(data.getInt()!=i)throw new IOException("nonsequential journal");data.get(tag);
            if(!MessageDigest.isEqual(tag,recordMac(1,i)))throw new IOException("journal record authentication failed");i++;
        }return i;
    }
    private void checkExternal(Checkpoint checkpoint,int local)throws IOException{
        if(checkpoint!=null && checkpoint.nextIndex(publicKey())!=local)throw new IOException("checkpoint/journal mismatch: freeze wallet; no automatic recovery");
    }
    private void validateMode(Checkpoint checkpoint){if(checkpointRequired!=(checkpoint!=null))throw new IllegalArgumentException("checkpoint mode mismatch");}
    private static void validateHeight(int h){if(h<MIN_H||h>MAX_H)throw new IllegalArgumentException("height must be 1..8");}
    private static void validateMessage(byte[] m){Objects.requireNonNull(m);if(m.length>MAX_MESSAGE_BYTES)throw new IllegalArgumentException("message too large");}
    private void ensureOpen(){if(closed)throw new IllegalStateException("wallet closed");}
    private FileChannel journal()throws IOException{return FileChannel.open(directory.resolve("state.log"),StandardOpenOption.READ,StandardOpenOption.WRITE);}
    private static FileLock lock(FileChannel c)throws IOException{
        try{FileLock lock=c.tryLock();if(lock==null)throw new IOException("wallet journal busy");return lock;}
        catch(OverlappingFileLockException e){throw new IOException("wallet journal busy",e);}
    }
    private static void writeNew(Path p,byte[] data)throws IOException{
        try(FileChannel c=FileChannel.open(p,StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){ByteBuffer b=ByteBuffer.wrap(data);while(b.hasRemaining())c.write(b);c.force(true);}
    }
    private static byte[] hash(byte[] message){try{return MessageDigest.getInstance("SHA-384").digest(message);}catch(GeneralSecurityException e){throw new IllegalStateException(e);}}
    private static byte[] mac(byte[] key,byte[] message){try{Mac m=Mac.getInstance("HmacSHA384");m.init(new SecretKeySpec(key,"HmacSHA384"));return m.doFinal(message);}catch(GeneralSecurityException e){throw new IllegalStateException(e);}}
    @Override public synchronized void close(){closed=true;Arrays.fill(seed,(byte)0);}
}
