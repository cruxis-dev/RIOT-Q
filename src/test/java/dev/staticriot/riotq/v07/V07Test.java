package dev.staticriot.riotq.v07;

import dev.staticriot.riotq.v05.SpreadSignature;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.nio.charset.StandardCharsets;

/** Synthetic tests only. In-memory checkpoint simulates CAS semantics, not durable storage. */
public final class V07Test {
    private static int checks;
    private static void check(boolean b){if(!b)throw new AssertionError("check "+(checks+1));checks++;}
    @FunctionalInterface interface Operation{void run()throws Exception;}
    private static void reject(Class<? extends Throwable> type,Operation op)throws Exception{
        try{op.run();}catch(Exception e){if(!type.isInstance(e))throw e;check(true);return;}throw new AssertionError("expected "+type.getSimpleName());
    }
    private static byte[] msg(int i){return ("RIOT-Q synthetic message "+i).getBytes(StandardCharsets.UTF_8);}
    private static byte[] flip(byte[] b,int at){byte[] c=b.clone();c[at]^=1;return c;}
    private static final class TestCheckpoint implements MerkleWallet.Checkpoint {
        final byte[] root;int next;boolean fail;
        TestCheckpoint(byte[] root){this.root=root.clone();}
        public synchronized int nextIndex(byte[] key)throws IOException{if(!Arrays.equals(root,key))throw new IOException("unknown wallet");return next;}
        public synchronized void reserve(byte[] key,int expected)throws IOException{if(nextIndex(key)!=expected||fail)throw new IOException("CAS refused");next++;}
    }
    public static void main(String[] args)throws Exception{
        byte[] seed=new byte[48]; Arrays.fill(seed,(byte)12);
        var profile=SpreadSignature.Profile.BPG384_WIDE;
        var a=SpreadSignature.deriveForResearch(profile,seed);var b=SpreadSignature.deriveForResearch(profile,seed);
        check(Arrays.equals(a.publicKey(),b.publicKey()));
        var c=SpreadSignature.deriveForResearch(profile,flip(seed,0));check(!Arrays.equals(a.publicKey(),c.publicKey()));c.destroy();
        b.destroy();reject(IllegalStateException.class,()->b.sign(msg(0)));
        byte[] sa=a.sign(msg(0));check(SpreadSignature.verify(profile,a.publicKey(),msg(0),sa));
        reject(IllegalStateException.class,()->a.sign(msg(1)));a.destroy();
        reject(IllegalArgumentException.class,()->SpreadSignature.deriveForResearch(profile,new byte[47]));
        Path temp=Files.createTempDirectory("riotq-v07-");
        try{
            // Independently computed Python fixture, with deliberately public seed.
            Properties vector=new Properties();
            try(var in=V07Test.class.getResourceAsStream("/riotq/v07.properties")){
                if(in==null)throw new AssertionError("missing v0.7 fixture");vector.load(in);
            }
            var hex=HexFormat.of();Path fixture=temp.resolve("public-fixture");Files.createDirectory(fixture);
            Files.write(fixture.resolve("wallet.bin"),hex.parseHex(vector.getProperty("metadata")));
            Files.write(fixture.resolve("state.log"),hex.parseHex(vector.getProperty("journal")));
            try(var w=MerkleWallet.open(fixture)){
                byte[] m=hex.parseHex(vector.getProperty("message"));
                check(Arrays.equals(w.publicKey(),hex.parseHex(vector.getProperty("public_key"))));
                byte[] signature=w.sign(m,null);
                check(Arrays.equals(signature,hex.parseHex(vector.getProperty("signature"))));
                check(MerkleWallet.verify(w.publicKey(),m,signature));
                check(Arrays.equals(Files.readAllBytes(fixture.resolve("state.log")),hex.parseHex(vector.getProperty("journal_after"))));
            }
            Path dir=temp.resolve("wallet");
            reject(IllegalArgumentException.class,()->MerkleWallet.create(temp.resolve("bad"),0,false));
            reject(IllegalArgumentException.class,()->MerkleWallet.create(temp.resolve("bad"),9,false));
            byte[] pk;List<byte[]> sigs=new ArrayList<>();
            try(var w=MerkleWallet.create(dir,2,false)){
                pk=w.publicKey();check(pk.length==53);check(w.capacity()==4);check(!w.checkpointRequired());check(w.nextIndex(null)==0);
                check(!Arrays.equals(pk,flip(pk,0)));byte[] copy=w.publicKey();copy[5]^=1;check(Arrays.equals(pk,w.publicKey()));
                reject(FileAlreadyExistsException.class,()->MerkleWallet.create(dir,2,false));
                reject(IllegalArgumentException.class,()->w.sign(new byte[MerkleWallet.MAX_MESSAGE_BYTES+1],null));check(w.nextIndex(null)==0);
                reject(IllegalArgumentException.class,()->w.sign(msg(0),new TestCheckpoint(pk)));
                sigs.add(w.sign(msg(0),null));check(w.nextIndex(null)==1);
                check(MerkleWallet.signatureIndex(sigs.get(0))==0);
                check(sigs.get(0).length==3540);
            }
            try(var w=MerkleWallet.open(dir)){
                check(Arrays.equals(pk,w.publicKey()));check(w.nextIndex(null)==1);
                try(var other=MerkleWallet.open(dir)){
                    // A held journal lock refuses another signer without consuming an index.
                    try(var ch=FileChannel.open(dir.resolve("state.log"),StandardOpenOption.WRITE);var lock=ch.lock()){
                        reject(IOException.class,()->other.sign(msg(99),null));
                    }
                    check(w.nextIndex(null)==1);
                    // Simultaneous calls: each successful signature has a unique index.
                    var pool=Executors.newFixedThreadPool(2);
                    try{
                        CountDownLatch start=new CountDownLatch(1);
                        Future<byte[]> f1=pool.submit(()->{start.await();try{return w.sign(msg(1),null);}catch(IOException busy){return null;}});
                        Future<byte[]> f2=pool.submit(()->{start.await();try{return other.sign(msg(2),null);}catch(IOException busy){return null;}});
                        start.countDown();byte[] s1=f1.get(),s2=f2.get();check(s1!=null||s2!=null);
                        if(s1==null)s1=w.sign(msg(1),null);if(s2==null)s2=other.sign(msg(2),null);
                        check(MerkleWallet.signatureIndex(s1)!=MerkleWallet.signatureIndex(s2));sigs.add(s1);sigs.add(s2);
                    }finally{pool.shutdownNow();}
                }
                sigs.add(w.sign(msg(3),null));check(w.nextIndex(null)==4);
                reject(IOException.class,()->w.sign(msg(4),null));check(w.nextIndex(null)==4);
            }
            Set<Integer> indices=new HashSet<>();
            for(int j=0;j<sigs.size();j++){
                byte[] sig=sigs.get(j);check(indices.add(MerkleWallet.signatureIndex(sig)));check(MerkleWallet.verify(pk,msg(j),sig));
                check(!MerkleWallet.verify(pk,msg(j+10),sig));check(!MerkleWallet.verify(flip(pk,5),msg(j),sig));
                check(!MerkleWallet.verify(flip(pk,0),msg(j),sig));check(!MerkleWallet.verify(pk,msg(j),flip(sig,3)));
                check(!MerkleWallet.verify(pk,msg(j),flip(sig,4)));check(!MerkleWallet.verify(pk,msg(j),flip(sig,84)));
                check(!MerkleWallet.verify(pk,msg(j),flip(sig,sig.length-1)));
                check(!MerkleWallet.verify(pk,msg(j),Arrays.copyOf(sig,sig.length-1)));
                check(!MerkleWallet.verify(pk,msg(j),Arrays.copyOf(sig,sig.length+1)));
                byte[] invalid=sig.clone();ByteBuffer.wrap(invalid).putInt(-1);check(!MerkleWallet.verify(pk,msg(j),invalid));
                ByteBuffer.wrap(invalid).putInt(4);check(!MerkleWallet.verify(pk,msg(j),invalid));
            }
            check(!MerkleWallet.verify(null,msg(0),sigs.get(0)));check(!MerkleWallet.verify(pk,null,sigs.get(0)));check(!MerkleWallet.verify(pk,msg(0),null));
            check(!MerkleWallet.verify(pk,new byte[MerkleWallet.MAX_MESSAGE_BYTES+1],sigs.get(0)));
            check(!MerkleWallet.verify(new byte[52],msg(0),sigs.get(0)));check(!MerkleWallet.verify(flip(pk,4),msg(0),sigs.get(0)));
            for(int h=1;h<=8;h++)check(MerkleWallet.signatureBytes(h)==3444+48*h);
            reject(IllegalArgumentException.class,()->MerkleWallet.signatureBytes(0));
            Path journal=dir.resolve("state.log");byte[] full=Files.readAllBytes(journal);check(full.length==48+4*52);
            Files.write(journal,flip(full,0));reject(IOException.class,()->MerkleWallet.open(dir));
            Files.write(journal,flip(full,52));reject(IOException.class,()->MerkleWallet.open(dir));
            Files.write(journal,flip(full,51));reject(IOException.class,()->MerkleWallet.open(dir));
            Files.write(journal,Arrays.copyOf(full,full.length-1));reject(IOException.class,()->MerkleWallet.open(dir));
            // Valid prefix rollback is intentionally undetectable in local-only mode. Do not sign after rollback.
            Files.write(journal,Arrays.copyOf(full,48));try(var w=MerkleWallet.open(dir)){check(w.nextIndex(null)==0);}
            Files.write(journal,full);try(var w=MerkleWallet.open(dir)){check(w.nextIndex(null)==4);w.close();reject(IllegalStateException.class,()->w.nextIndex(null));}
            Files.delete(journal);reject(IOException.class,()->MerkleWallet.open(dir));Files.write(journal,full,StandardOpenOption.CREATE_NEW);
            Path meta=dir.resolve("wallet.bin");byte[] metadata=Files.readAllBytes(meta);
            Files.write(meta,flip(metadata,metadata.length-1));reject(IOException.class,()->MerkleWallet.open(dir));Files.write(meta,metadata);
            Files.write(meta,flip(metadata,5));reject(IOException.class,()->MerkleWallet.open(dir));Files.write(meta,metadata);
            Path external=temp.resolve("checkpoint");
            TestCheckpoint cp;byte[] first,root,initial;
            try(var w=MerkleWallet.create(external,2,true)){
                root=w.publicKey();cp=new TestCheckpoint(root);check(w.checkpointRequired());
                reject(IllegalArgumentException.class,()->w.sign(msg(0),null));
                initial=Files.readAllBytes(external.resolve("state.log"));first=w.sign(msg(0),cp);check(cp.next==1);check(w.nextIndex(cp)==1);
                check(MerkleWallet.verify(root,msg(0),first));check(!MerkleWallet.verify(pk,msg(0),first));
            }
            Path ej=external.resolve("state.log");byte[] after=Files.readAllBytes(ej);
            Files.write(ej,initial);try(var w=MerkleWallet.open(external)){
                reject(IOException.class,()->w.nextIndex(cp));reject(IOException.class,()->w.sign(msg(1),cp));check(cp.next==1);
                check(Arrays.equals(initial,Files.readAllBytes(ej)));
            }
            Files.write(ej,after);
            // Clone with the same seed and journal: shared checkpoint rejects stale state after original advances.
            Path clone=temp.resolve("clone");Files.createDirectory(clone);Files.copy(external.resolve("wallet.bin"),clone.resolve("wallet.bin"));Files.copy(ej,clone.resolve("state.log"));
            try(var w=MerkleWallet.open(external);var duplicate=MerkleWallet.open(clone)){
                byte[] second=w.sign(msg(1),cp);check(MerkleWallet.verify(root,msg(1),second));check(cp.next==2);
                reject(IOException.class,()->duplicate.sign(msg(2),cp));
                cp.fail=true;reject(IOException.class,()->w.sign(msg(2),cp));check(cp.next==2);
                // Local reservation is burned; mismatch freezes further signing.
                cp.fail=false;reject(IOException.class,()->w.sign(msg(3),cp));
                check(Files.size(ej)==48+3*52);
            }
            System.out.println("Local-only valid-prefix rollback: undetected as expected (no signature attempted).");
            System.out.println("Independent checkpoint simulation: rollback, stale clone and failed CAS rejected.");
        }finally{try(var files=Files.walk(temp)){for(Path p:files.sorted(Comparator.reverseOrder()).toList())Files.delete(p);}}
        System.out.println("Passed "+checks+" v0.7 wallet checks (not a security proof).");
    }
}
