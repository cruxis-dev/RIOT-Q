package dev.staticriot.riotq.v08;

import dev.staticriot.riotq.v07.MerkleWallet;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.concurrent.*;

/** Offline synthetic ledger. No networking, consensus, real assets or production security. */
public final class TestChain {
    public static final int HASH_BYTES=48, MAX_TRANSACTIONS=256;
    public static final long MAX_SUPPLY=1_000_000_000_000L;
    private static final int TX_MAGIC=0x52515431, BLOCK_MAGIC=0x52514231, ROOT_MAGIC=0x52515731;
    private static final int BODY_BYTES=4+48+53+48+8+8;
    private static final int HEADER_BYTES=4+48+8+48+4;
    private static final int MAX_TX_BYTES=BODY_BYTES+4+3828;
    public static final int MAX_BLOCK_BYTES=HEADER_BYTES+MAX_TRANSACTIONS*(4+MAX_TX_BYTES);
    private static final HexFormat HEX=HexFormat.of();
    private final byte[] chainId;
    private byte[] tip;
    private long height;
    private Map<String,Account> accounts=new HashMap<>();
    private record Account(long balance,long nonce,BitSet spent) {
        Account copy(){return new Account(balance,nonce,(BitSet)spent.clone());}
    }
    private static Account empty(){return new Account(0,0,new BitSet());}
    private static byte[] hash(String domain,byte[] data){
        try{var d=MessageDigest.getInstance("SHA-384");d.update(domain.getBytes(StandardCharsets.US_ASCII));d.update((byte)0);return d.digest(data);}
        catch(NoSuchAlgorithmException e){throw new AssertionError(e);}
    }
    private static byte[] fixed(byte[] bytes,int n){if(bytes==null||bytes.length!=n)throw new IllegalArgumentException("invalid field length");return bytes.clone();}
    private static byte[] key(byte[] bytes){byte[] k=fixed(bytes,53);if(ByteBuffer.wrap(k).getInt()!=ROOT_MAGIC||(k[4]&255)<1||(k[4]&255)>8)throw new IllegalArgumentException("wallet public key format");return k;}
    private static byte[] addressBytes(String text){if(text==null||!text.matches("[0-9a-f]{96}"))throw new IllegalArgumentException("canonical lowercase address required");return HEX.parseHex(text);}
    public static String address(byte[] walletPublicKey){return HEX.formatHex(hash("RQ8/address",key(walletPublicKey)));}
    private static byte[] read(ByteBuffer b,int n){byte[] x=new byte[n];b.get(x);return x;}
    private static void require(boolean valid,String message){if(!valid)throw new IllegalArgumentException(message);}

    /** Genesis ID commits to a caller-chosen 32-byte network namespace and sorted allocations. */
    public TestChain(byte[] networkNamespace,Map<String,Long> genesis){
        byte[] namespace=fixed(networkNamespace,32);Objects.requireNonNull(genesis);
        require(genesis.size()<=4096,"too many genesis accounts");
        var sorted=new TreeMap<>(genesis);
        ByteBuffer b=ByteBuffer.allocate(32+4+56*sorted.size()).put(namespace).putInt(sorted.size());long total=0;
        for(var e:sorted.entrySet()){
            byte[] addr=addressBytes(e.getKey());long amount=Objects.requireNonNull(e.getValue());
            require(amount>0&&amount<=MAX_SUPPLY-total,"genesis supply");total+=amount;
            b.put(addr).putLong(amount);accounts.put(e.getKey(),new Account(amount,0,new BitSet()));
        }
        chainId=hash("RQ8/genesis",b.array());tip=hash("RQ8/genesis-tip",chainId);
    }
    public byte[] chainId(){return chainId.clone();}
    public synchronized byte[] tip(){return tip.clone();}
    public synchronized long height(){return height;}
    public synchronized long balance(String address){addressBytes(address);return accounts.getOrDefault(address,empty()).balance;}
    public synchronized long nextNonce(String address){addressBytes(address);return accounts.getOrDefault(address,empty()).nonce;}

    /** Fixed-length canonical body plus exact-length Merkle signature. Big-endian integers. */
    public static final class Transaction {
        private final byte[] chain,sender,recipient,signature;
        private final long amount,nonce;
        private Transaction(byte[] chain,byte[] sender,byte[] recipient,long amount,long nonce,byte[] signature){
            this.chain=fixed(chain,48);this.sender=key(sender);this.recipient=fixed(recipient,48);
            require(amount>0&&amount<=MAX_SUPPLY&&nonce>=0,"amount or nonce out of bounds");
            this.amount=amount;this.nonce=nonce;
            this.signature=fixed(signature,MerkleWallet.signatureBytes(this.sender[4]&255));
        }
        public static byte[] signingBody(byte[] chain,byte[] sender,String recipient,long amount,long nonce){
            require(amount>0&&amount<=MAX_SUPPLY&&nonce>=0,"amount or nonce out of bounds");
            return ByteBuffer.allocate(BODY_BYTES).putInt(TX_MAGIC).put(fixed(chain,48)).put(key(sender)).put(addressBytes(recipient)).putLong(amount).putLong(nonce).array();
        }
        public static Transaction sign(byte[] chain,MerkleWallet wallet,MerkleWallet.Checkpoint checkpoint,String recipient,long amount,long nonce)throws IOException{
            byte[] id=fixed(chain,48),pk=wallet.publicKey();byte[] body=signingBody(id,pk,recipient,amount,nonce);
            require(!address(pk).equals(recipient),"self-transfer unsupported");
            return new Transaction(id,pk,addressBytes(recipient),amount,nonce,wallet.sign(body,checkpoint));
        }
        public byte[] body(){return signingBody(chain,sender,recipient(),amount,nonce);}
        public String sender(){return address(sender);}
        public String recipient(){return HEX.formatHex(recipient);}
        public long amount(){return amount;}
        public long nonce(){return nonce;}
        public int leafIndex(){return MerkleWallet.signatureIndex(signature);}
        public boolean verify(){return MerkleWallet.verify(sender,body(),signature);}
        public byte[] encode(){return ByteBuffer.allocate(BODY_BYTES+4+signature.length).put(body()).putInt(signature.length).put(signature).array();}
        public byte[] id(){return hash("RQ8/transaction",encode());}
        public static Transaction decode(byte[] wire){
            require(wire!=null&&wire.length>=BODY_BYTES+4&&wire.length<=MAX_TX_BYTES,"transaction length");
            ByteBuffer b=ByteBuffer.wrap(wire.clone());require(b.getInt()==TX_MAGIC,"transaction magic");
            byte[] chain=read(b,48),sender=key(read(b,53)),recipient=read(b,48);long amount=b.getLong(),nonce=b.getLong();int n=b.getInt();
            require(n==MerkleWallet.signatureBytes(sender[4]&255)&&n==b.remaining(),"signature length or trailing bytes");
            return new Transaction(chain,sender,recipient,amount,nonce,read(b,n));
        }
    }
    public static final class Block {
        private final byte[] chain,parent;
        private final long height;
        private final List<Transaction> transactions;
        public Block(byte[] chain,byte[] parent,long height,List<Transaction> transactions){
            this.chain=fixed(chain,48);this.parent=fixed(parent,48);require(height>0,"block height");this.height=height;
            require(transactions!=null&&!transactions.isEmpty()&&transactions.size()<=MAX_TRANSACTIONS,"block transaction count");this.transactions=List.copyOf(transactions);
        }
        public List<Transaction> transactions(){return transactions;}
        public byte[] encode(){
            List<byte[]> tx=transactions.stream().map(Transaction::encode).toList();int size=HEADER_BYTES;for(byte[] t:tx)size+=4+t.length;
            ByteBuffer b=ByteBuffer.allocate(size).putInt(BLOCK_MAGIC).put(chain).putLong(height).put(parent).putInt(tx.size());for(byte[] t:tx)b.putInt(t.length).put(t);return b.array();
        }
        public byte[] id(){return hash("RQ8/block",encode());}
        public static Block decode(byte[] wire){
            require(wire!=null&&wire.length>=HEADER_BYTES&&wire.length<=MAX_BLOCK_BYTES,"block length");ByteBuffer b=ByteBuffer.wrap(wire.clone());require(b.getInt()==BLOCK_MAGIC,"block magic");
            byte[] chain=read(b,48);long height=b.getLong();byte[] parent=read(b,48);int n=b.getInt();require(n>0&&n<=MAX_TRANSACTIONS,"block count");
            List<Transaction> tx=new ArrayList<>(n);for(int i=0;i<n;i++){require(b.remaining()>=4,"missing transaction length");int len=b.getInt();require(len>0&&len<=MAX_TX_BYTES&&len<=b.remaining(),"transaction frame length");tx.add(Transaction.decode(read(b,len)));}require(!b.hasRemaining(),"trailing block bytes");return new Block(chain,parent,height,tx);
        }
    }
    public synchronized Block propose(List<Transaction> transactions){return new Block(chainId,tip,Math.addExact(height,1),transactions);}
    /** Validate all transactions against an isolated copy, then commit once. No consensus or persistence. */
    public synchronized void apply(Block block){applyParallel(block,1);}
    public synchronized void applyParallel(Block block,int workers){
        try{applyDurably(block,workers,()->{});}catch(IOException impossible){throw new AssertionError(impossible);}
    }
    @FunctionalInterface interface Commit {void persist()throws IOException;}
    private static void verifyAll(List<Transaction> tx,int workers){
        if(workers==1){for(Transaction t:tx)require(t.verify(),"invalid signature");return;}
        ExecutorService pool=Executors.newFixedThreadPool(Math.min(workers,tx.size()));
        try{
            List<Callable<Boolean>> tasks=tx.stream().<Callable<Boolean>>map(t->t::verify).toList();
            for(Future<Boolean> f:pool.invokeAll(tasks))require(f.get(),"invalid signature");
        }catch(InterruptedException e){Thread.currentThread().interrupt();throw new IllegalStateException("verification interrupted",e);}
        catch(ExecutionException e){throw new IllegalStateException("verification failed",e.getCause());}
        finally{pool.shutdownNow();}
    }
    synchronized void applyDurably(Block block,int workers,Commit commit)throws IOException{
        require(workers>=1&&workers<=32,"workers must be 1..32");
        Objects.requireNonNull(block);require(Arrays.equals(chainId,block.chain),"wrong block chain");require(Arrays.equals(tip,block.parent)&&block.height==Math.addExact(height,1),"wrong parent or height");
        Map<String,Account> next=new HashMap<>();accounts.forEach((a,v)->next.put(a,v.copy()));
        for(Transaction tx:block.transactions){
            require(Arrays.equals(chainId,tx.chain),"wrong transaction chain");String from=tx.sender(),to=tx.recipient();require(!from.equals(to),"self-transfer unsupported");
            Account a=next.getOrDefault(from,empty()),b=next.getOrDefault(to,empty());
            require(tx.nonce==a.nonce&&a.nonce<Long.MAX_VALUE,"wrong nonce");require(tx.amount<=a.balance,"insufficient balance");
            int index=tx.leafIndex();require(index>=0&&index<(1<<(tx.sender[4]&255))&&!a.spent.get(index),"invalid or reused Merkle leaf");
            a.spent.set(index);
            next.put(from,new Account(a.balance-tx.amount,a.nonce+1,a.spent));next.put(to,new Account(Math.addExact(b.balance,tx.amount),b.nonce,b.spent));
        }
        verifyAll(block.transactions,workers);
        byte[] newTip=block.id();commit.persist();accounts=next;tip=newTip;height=block.height;
    }
}
