package dev.staticriot.riotq.v081;
import dev.staticriot.riotq.v07.*;
import dev.staticriot.riotq.v08.*;
import java.nio.file.*;
import java.util.*;
import java.io.*;

/** Offline multi-block workload with disposable wallets. Not network TPS. */
public final class HardeningBenchmark {
    private static final char[] PASSWORD="disposable-benchmark-password".toCharArray();
    private static void erase(Path dir)throws IOException{try(var files=Files.walk(dir)){for(Path p:files.sorted(Comparator.reverseOrder()).toList())Files.deleteIfExists(p);}}
    private static long now(){return System.nanoTime();}
    private static long median(long[] values){long[] sorted=values.clone();Arrays.sort(sorted);return sorted[(sorted.length-1)/2];}
    private static void check(boolean b,String m){if(!b)throw new AssertionError(m);}
    public static void main(String[] args)throws Exception{
        int blocks=args.length>0?Integer.parseInt(args[0]):4, count=args.length>1?Integer.parseInt(args[1]):256,workers=args.length>2?Integer.parseInt(args[2]):4;
        if(blocks<1||blocks>40||count<1||count>256||workers<1||workers>32||args.length>4)throw new IllegalArgumentException("blocks 1..40, transactions 1..256, workers 1..32, optional output directory");
        Path out=args.length>3?Path.of(args[3]):Path.of("target","hardening-benchmarks-"+blocks+"x"+count+"-w"+workers);
        Files.createDirectories(out);if(Files.exists(out.resolve("summary.txt")))throw new IOException("output already exists; choose a fresh directory");
        Path temp=Files.createTempDirectory("rq081-bench-");StringBuilder sample=new StringBuilder("block,transactions,sign_ns,serial_apply_ns,parallel_apply_ns,persistent_apply_ns,block_bytes\n");
        StringBuilder opening=new StringBuilder("iteration,legacy_reopen_ns,encrypted_cached_reopen_ns\n");
        try{
            Path legacy=temp.resolve("legacy"),encrypted=temp.resolve("encrypted");byte[] cachedRoot;
            long start=now();try(var w=MerkleWallet.create(legacy,8,false)){}long legacyCreate=now()-start;
            start=now();try(var w=MerkleWallet.createEncrypted(encrypted,8,false,PASSWORD)){cachedRoot=w.publicKey();}long encryptedCreate=now()-start;
            long[] old=new long[5],cached=new long[5];
            // Alternate order; first pair is an unrecorded warmup.
            for(int i=-1;i<5;i++){
                long a,b;
                if(i%2==0){start=now();try(var w=MerkleWallet.openEncrypted(encrypted,PASSWORD)){check(Arrays.equals(w.publicKey(),cachedRoot),"cached root");}b=now()-start;start=now();try(var w=MerkleWallet.open(legacy)){}a=now()-start;}
                else{start=now();try(var w=MerkleWallet.open(legacy)){}a=now()-start;start=now();try(var w=MerkleWallet.openEncrypted(encrypted,PASSWORD)){check(Arrays.equals(w.publicKey(),cachedRoot),"cached root");}b=now()-start;}
                if(i>=0){old[i]=a;cached[i]=b;opening.append(i).append(',').append(a).append(',').append(b).append('\n');}
            }
            byte[] ns=new byte[32];Map<String,Long> genesis=new TreeMap<>();List<Path> wallets=new ArrayList<>(),checkpoints=new ArrayList<>();List<String> senders=new ArrayList<>();String receiver;
            try(var w=MerkleWallet.createEncrypted(temp.resolve("receiver"),1,false,PASSWORD)){receiver=TestChain.address(w.publicKey());}
            int height=1;while((1<<height)<count)height++;
            for(int i=0;i<blocks;i++){Path dir=temp.resolve("sender-"+i),cp=temp.resolve("checkpoint-"+i);try(var w=MerkleWallet.createEncrypted(dir,height,true,PASSWORD)){FileCheckpoint.enroll(cp,w.publicKey());String a=TestChain.address(w.publicKey());genesis.put(a,(long)count);senders.add(a);}wallets.add(dir);checkpoints.add(cp);}
            var serial=new TestChain(ns,genesis);var parallel=new TestChain(ns,genesis);long sumSign=0,sumSerial=0,sumParallel=0,sumPersist=0;
            Path journal=temp.resolve("ledger.log");byte[] tip;
            try(var disk=PersistentChain.create(journal,ns,genesis)){
                for(int i=0;i<blocks;i++){
                    List<TestChain.Transaction> tx=new ArrayList<>();long sign;
                    try(var w=MerkleWallet.openEncrypted(wallets.get(i),PASSWORD)){var cp=new FileCheckpoint(checkpoints.get(i));start=now();for(int j=0;j<count;j++)tx.add(TestChain.Transaction.sign(disk.chainId(),w,cp,receiver,1,j));sign=now()-start;}
                    var block=disk.propose(tx);long seq,par;
                    if(i%2==0){start=now();serial.apply(block);seq=now()-start;start=now();parallel.applyParallel(block,workers);par=now()-start;}
                    else{start=now();parallel.applyParallel(block,workers);par=now()-start;start=now();serial.apply(block);seq=now()-start;}
                    start=now();disk.apply(block,workers);long persistent=now()-start;
                    check(Arrays.equals(disk.tip(),serial.tip())&&Arrays.equals(disk.tip(),parallel.tip()),"replica tip mismatch");check(disk.balance(senders.get(i))==0&&disk.balance(receiver)==(long)(i+1)*count,"balance mismatch");
                    sumSign+=sign;sumSerial+=seq;sumParallel+=par;sumPersist+=persistent;
                    sample.append(i+1).append(',').append(count).append(',').append(sign).append(',').append(seq).append(',').append(par).append(',').append(persistent).append(',').append(block.encode().length).append('\n');
                    System.out.printf(Locale.ROOT,"Block %d/%d: serial %.3f ms | parallel %.3f ms | persistent %.3f ms%n",i+1,blocks,seq/1e6,par/1e6,persistent/1e6);
                }tip=disk.tip();
            }
            start=now();try(var recovered=PersistentChain.openAtTip(journal,ns,genesis,tip)){check(recovered.height()==blocks&&recovered.balance(receiver)==(long)blocks*count,"replay invariant");for(String sender:senders)check(recovered.balance(sender)==0&&recovered.nextNonce(sender)==count,"replayed sender state");}long replay=now()-start;
            long tx=(long)blocks*count;
            String result=String.format(Locale.ROOT,"blocks=%d%ntransactions=%d%nworkers=%d%nlegacy_create_ns=%d%nencrypted_create_ns=%d%nlegacy_reopen_p50_ns=%d%nencrypted_reopen_p50_ns=%d%nsign_total_ns=%d%nserial_apply_ns=%d%nparallel_apply_ns=%d%npersistent_apply_ns=%d%nserial_tx_per_second=%.3f%nparallel_tx_per_second=%.3f%npersistent_tx_per_second=%.3f%nledger_bytes=%d%nledger_replay_ns=%d%nfinal_receiver_balance=%d%nreplica_tip=%s%nresult=PASS%n",blocks,tx,workers,legacyCreate,encryptedCreate,median(old),median(cached),sumSign,sumSerial,sumParallel,sumPersist,tx*1e9/sumSerial,tx*1e9/sumParallel,tx*1e9/sumPersist,Files.size(journal),replay,tx,HexFormat.of().formatHex(tip));
            Files.writeString(out.resolve("environment.txt"),"java="+System.getProperty("java.version")+"\nos="+System.getProperty("os.name")+"\nprocessors="+Runtime.getRuntime().availableProcessors()+"\nmax_heap="+Runtime.getRuntime().maxMemory()+"\nmode=offline; new worker pool per block; local file checkpoint; five paired reopen samples, one warmup; no dedicated block warmup\n");
            Files.writeString(out.resolve("reopen.csv"),opening);Files.writeString(out.resolve("samples.csv"),sample);Files.writeString(out.resolve("summary.txt"),result);System.out.print(result);
        }finally{erase(temp);}
    }
}
