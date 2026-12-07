package dev.staticriot.riotq.v08;

import java.io.*;
import java.nio.*;
import java.nio.channels.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

/** Research-only append journal. Valid-prefix rollback requires an external trusted tip. */
public final class PersistentChain implements AutoCloseable {
    private static final int MAGIC=0x52514c31, HEADER=4+48;
    private final TestChain chain;
    private final FileChannel file;
    private final FileLock lock;
    private boolean unusable;
    private PersistentChain(Path path,byte[] namespace,Map<String,Long> genesis,boolean create)throws IOException{
        chain=new TestChain(namespace,genesis);
        file=create?FileChannel.open(path,StandardOpenOption.CREATE_NEW,StandardOpenOption.READ,StandardOpenOption.WRITE)
                   :FileChannel.open(path,StandardOpenOption.READ,StandardOpenOption.WRITE);
        FileLock acquired=null;
        try{
            try{acquired=file.tryLock();}catch(OverlappingFileLockException e){throw new IOException("ledger busy",e);}
            if(acquired==null)throw new IOException("ledger busy");
            if(create){write(ByteBuffer.allocate(HEADER).putInt(MAGIC).put(chain.chainId()).flip());file.force(true);}
            else replay();
            lock=acquired;
        }catch(IOException|RuntimeException|Error e){try{if(acquired!=null)acquired.release();}finally{file.close();}throw e;}
    }
    public static PersistentChain create(Path path,byte[] namespace,Map<String,Long> genesis)throws IOException{return new PersistentChain(path,namespace,genesis,true);}
    public static PersistentChain open(Path path,byte[] namespace,Map<String,Long> genesis)throws IOException{return new PersistentChain(path,namespace,genesis,false);}
    /** trustedTip must come from outside the restored ledger, not the same backup. */
    public static PersistentChain openAtTip(Path path,byte[] namespace,Map<String,Long> genesis,byte[] trustedTip)throws IOException{
        if(trustedTip==null||trustedTip.length!=48)throw new IllegalArgumentException("trusted tip length");
        PersistentChain result=open(path,namespace,genesis);
        if(!MessageDigest.isEqual(result.tip(),trustedTip)){result.close();throw new IOException("ledger tip mismatch");}
        return result;
    }
    private void read(ByteBuffer b)throws IOException{while(b.hasRemaining())if(file.read(b)<0)throw new EOFException("partial ledger record");b.flip();}
    private void write(ByteBuffer b)throws IOException{while(b.hasRemaining())file.write(b);}
    private void replay()throws IOException{
        file.position(0);ByteBuffer header=ByteBuffer.allocate(HEADER);read(header);byte[] id=new byte[48];
        if(header.getInt()!=MAGIC)throw new IOException("ledger magic");header.get(id);
        if(!MessageDigest.isEqual(id,chain.chainId()))throw new IOException("genesis mismatch");
        while(file.position()<file.size()){
            ByteBuffer length=ByteBuffer.allocate(4);read(length);int n=length.getInt();
            if(n<1||n>TestChain.MAX_BLOCK_BYTES||file.size()-file.position()<(long)n+48)throw new IOException("partial or invalid ledger frame");
            ByteBuffer body=ByteBuffer.allocate(n);read(body);ByteBuffer hash=ByteBuffer.allocate(48);read(hash);
            try{var block=TestChain.Block.decode(body.array());if(!MessageDigest.isEqual(block.id(),hash.array()))throw new IOException("block digest mismatch");chain.apply(block);}
            catch(IllegalArgumentException e){throw new IOException("invalid ledger block",e);}
        }
    }
    private void ensure(){if(unusable)throw new IllegalStateException("ledger closed or write failed; reopen and inspect");}
    public synchronized byte[] chainId(){ensure();return chain.chainId();}
    public synchronized byte[] tip(){ensure();return chain.tip();}
    public synchronized long height(){ensure();return chain.height();}
    public synchronized long balance(String address){ensure();return chain.balance(address);}
    public synchronized long nextNonce(String address){ensure();return chain.nextNonce(address);}
    public synchronized TestChain.Block propose(List<TestChain.Transaction> tx){ensure();return chain.propose(tx);}
    public synchronized void apply(TestChain.Block block,int workers)throws IOException{
        ensure();chain.applyDurably(block,workers,()->{
            try{
                byte[] body=block.encode();file.position(file.size());
                write(ByteBuffer.allocate(4).putInt(body.length).flip());write(ByteBuffer.wrap(body));write(ByteBuffer.wrap(block.id()));file.force(true);
            }catch(IOException|RuntimeException|Error e){unusable=true;throw e;}
        });
    }
    @Override public synchronized void close()throws IOException{unusable=true;try{if(lock.isValid())lock.release();}finally{file.close();}}
}
