package dev.staticriot.riotq.v08;

import dev.staticriot.riotq.v07.MerkleWallet;
import java.nio.file.*;
import java.util.*;
import java.io.IOException;

/** Sequential offline workload. Measures sign and complete block validation separately. */
public final class ChainBenchmark {
    private static void cleanup(Path dir)throws IOException{try(var files=Files.walk(dir)){for(Path p:files.sorted(Comparator.reverseOrder()).toList())Files.deleteIfExists(p);}}
    public static void main(String[] args)throws Exception{
        int count=args.length==0?100:Integer.parseInt(args[0]);if(count<1||count>256)throw new IllegalArgumentException("count must be 1..256");
        Path temp=Files.createTempDirectory("riotq-v08-bench-");Path out=Path.of("target","chain-benchmarks");Files.createDirectories(out);
        try(var sender=MerkleWallet.create(temp.resolve("sender"),8,false);var receiver=MerkleWallet.create(temp.resolve("receiver"),1,false)){
            String a=TestChain.address(sender.publicKey()),b=TestChain.address(receiver.publicKey());var chain=new TestChain(new byte[32],Map.of(a,(long)count));
            List<TestChain.Transaction> tx=new ArrayList<>();StringBuilder samples=new StringBuilder("index,sign_ns,transaction_bytes\n");long allSign=0;
            for(int i=0;i<count;i++){long start=System.nanoTime();var t=TestChain.Transaction.sign(chain.chainId(),sender,null,b,1,i);long elapsed=System.nanoTime()-start;allSign+=elapsed;tx.add(t);samples.append(i).append(',').append(elapsed).append(',').append(t.encode().length).append('\n');}
            var block=chain.propose(tx);byte[] encoded=block.encode();long start=System.nanoTime();var decoded=TestChain.Block.decode(encoded);long parse=System.nanoTime()-start;start=System.nanoTime();chain.apply(decoded);long apply=System.nanoTime()-start;
            if(chain.balance(a)!=0||chain.balance(b)!=count||chain.nextNonce(a)!=count||chain.height()!=1)throw new AssertionError("ledger invariant");
            String result=String.format(Locale.ROOT,"transactions=%d%nblock_bytes=%d%nsign_total_ns=%d%nparse_ns=%d%napply_ns=%d%napply_tx_per_second=%.3f%nfinal_sender_balance=0%nfinal_receiver_balance=%d%nresult=PASS%n",count,encoded.length,allSign,parse,apply,count*1e9/apply,count);
            Files.writeString(out.resolve("samples.csv"),samples);Files.writeString(out.resolve("summary.txt"),result);Files.writeString(out.resolve("environment.txt"),"java="+System.getProperty("java.version")+"\nos="+System.getProperty("os.name")+"\nprocessors="+Runtime.getRuntime().availableProcessors()+"\nmax_heap="+Runtime.getRuntime().maxMemory()+"\nmode=offline single block, local-only disposable wallet, no dedicated warmup\n");System.out.print(result);
        }finally{cleanup(temp);}
    }
}
