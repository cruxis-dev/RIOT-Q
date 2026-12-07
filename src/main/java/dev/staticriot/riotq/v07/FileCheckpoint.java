package dev.staticriot.riotq.v07;

import java.io.*;
import java.nio.*;
import java.nio.channels.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;

/** Local research CAS journal, not independent anti-rollback storage. Never auto-enroll. */
public final class FileCheckpoint implements MerkleWallet.Checkpoint {
    private static final Object GUARD=new Object();
    private static final int MAGIC=0x52514331, HEADER=4+53, RECORD=4+48;
    private final Path file;
    public FileCheckpoint(Path file){this.file=Objects.requireNonNull(file).toAbsolutePath().normalize();}
    private static int capacity(byte[] root){
        if(root==null||root.length!=53||ByteBuffer.wrap(root).getInt()!=0x52515731||(root[4]&255)<1||(root[4]&255)>8)throw new IllegalArgumentException("invalid wallet root");
        return 1<<(root[4]&255);
    }
    private static byte[] hash(byte[] x){try{return MessageDigest.getInstance("SHA-384").digest(x);}catch(NoSuchAlgorithmException e){throw new AssertionError(e);}}
    private static byte[] tag(byte[] root,int index,byte[] previous){return hash(ByteBuffer.allocate(4+53+4+48).putInt(MAGIC).put(root).putInt(index).put(previous).array());}
    private static void write(FileChannel c,ByteBuffer b)throws IOException{while(b.hasRemaining())c.write(b);}
    /** Enroll only a newly created checkpoint-required wallet before its first signature. */
    public static FileCheckpoint enroll(Path path,byte[] root)throws IOException{
        byte[] key=root.clone();capacity(key);FileCheckpoint result=new FileCheckpoint(path);
        try(FileChannel c=FileChannel.open(result.file,StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            write(c,ByteBuffer.allocate(HEADER).putInt(MAGIC).put(key).flip());c.force(true);
        }return result;
    }
    private int access(byte[] root,Integer expected)throws IOException{
        byte[] key=root.clone();int cap=capacity(key);
        synchronized(GUARD){try(FileChannel c=FileChannel.open(file,StandardOpenOption.READ,StandardOpenOption.WRITE);FileLock lock=c.lock()){
            long length=c.size();if(length<HEADER||(length-HEADER)%RECORD!=0||length>HEADER+(long)cap*RECORD)throw new IOException("invalid checkpoint size");
            ByteBuffer data=ByteBuffer.allocate((int)length);while(data.hasRemaining())if(c.read(data)<0)throw new EOFException("partial checkpoint");data.flip();
            byte[] stored=new byte[53];if(data.getInt()!=MAGIC)throw new IOException("checkpoint magic");data.get(stored);
            if(!MessageDigest.isEqual(stored,key))throw new IOException("checkpoint wallet mismatch");
            byte[] previous=new byte[48];int index=0;
            while(data.hasRemaining()){
                if(data.getInt()!=index)throw new IOException("checkpoint order");byte[] actual=new byte[48];data.get(actual);
                if(!MessageDigest.isEqual(actual,tag(key,index,previous)))throw new IOException("checkpoint digest mismatch");previous=actual;index++;
            }
            if(expected!=null){if(expected!=index||index>=cap)throw new IOException("checkpoint CAS failed");c.position(length);write(c,ByteBuffer.allocate(RECORD).putInt(index).put(tag(key,index,previous)).flip());c.force(true);}
            return index;
        }}
    }
    public int nextIndex(byte[] root)throws IOException{return access(root,null);}
    public void reserve(byte[] root,int expected)throws IOException{access(root,expected);}
}
