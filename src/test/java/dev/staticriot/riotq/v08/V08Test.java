package dev.staticriot.riotq.v08;

import dev.staticriot.riotq.v07.MerkleWallet;
import java.nio.file.*;
import java.util.*;
import java.io.IOException;

/** Synthetic test-only wallets. Never use real wallet state. */
public final class V08Test {
    private static int checks;
    private static void check(boolean ok,String msg){if(!ok)throw new AssertionError(msg);checks++;}
    private static void reject(Runnable action,String msg){try{action.run();}catch(IllegalArgumentException expected){checks++;return;}throw new AssertionError("accepted: "+msg);}
    private static byte[] flip(byte[] b,int at){byte[] c=b.clone();c[at]^=1;return c;}
    private static void cleanup(Path dir)throws IOException{try(var files=Files.walk(dir)){for(Path p:files.sorted(Comparator.reverseOrder()).toList())Files.deleteIfExists(p);}}
    public static void main(String[] args)throws Exception{
        Path temp=Files.createTempDirectory("riotq-v08-test-");
        try(var alice=MerkleWallet.create(temp.resolve("alice"),4,false);var bob=MerkleWallet.create(temp.resolve("bob"),3,false)){
            String a=TestChain.address(alice.publicKey()),b=TestChain.address(bob.publicKey());byte[] ns=new byte[32];ns[0]=42;
            Map<String,Long> genesis=Map.of(a,100L,b,20L);var ledger=new TestChain(ns,genesis);var replica=new TestChain(ns,genesis);
            check(a.length()==96&&!a.equals(b),"addresses");check(Arrays.equals(ledger.chainId(),replica.chainId()),"deterministic genesis");
            check(!Arrays.equals(ledger.chainId(),new TestChain(ns,Map.of(a,101L,b,20L)).chainId()),"genesis binding");
            reject(()->new TestChain(ns,Map.of(a,0L)),"zero genesis");reject(()->new TestChain(ns,Map.of(a,TestChain.MAX_SUPPLY,b,1L)),"supply cap");
            var t=TestChain.Transaction.sign(ledger.chainId(),alice,null,b,30,0);
            check(t.verify()&&t.leafIndex()==0,"signature");check(t.body().length==169,"canonical body length");
            check(Arrays.equals(t.encode(),TestChain.Transaction.decode(t.encode()).encode()),"transaction roundtrip");
            check(Arrays.equals(t.id(),TestChain.Transaction.decode(t.encode()).id()),"transaction id");
            reject(()->TestChain.Transaction.decode(Arrays.copyOf(t.encode(),t.encode().length+1)),"trailing tx bytes");
            reject(()->TestChain.Transaction.decode(Arrays.copyOf(t.encode(),20)),"truncated tx");
            var altered=TestChain.Transaction.decode(flip(t.encode(),t.encode().length-1));check(!altered.verify(),"signature mutation");
            reject(()->ledger.apply(ledger.propose(List.of(altered))),"bad signature");check(ledger.height()==0&&ledger.balance(a)==100,"atomic invalid signature");
            var block=ledger.propose(List.of(t));byte[] wire=block.encode();
            check(Arrays.equals(wire,TestChain.Block.decode(wire).encode()),"block roundtrip");
            reject(()->TestChain.Block.decode(Arrays.copyOf(wire,wire.length+1)),"trailing block bytes");reject(()->TestChain.Block.decode(Arrays.copyOf(wire,wire.length-1)),"truncated block");
            byte[] wrongParent=flip(ledger.tip(),0);reject(()->ledger.apply(new TestChain.Block(ledger.chainId(),wrongParent,1,List.of(t))),"wrong parent");
            reject(()->ledger.apply(new TestChain.Block(ledger.chainId(),ledger.tip(),2,List.of(t))),"wrong height");
            byte[] otherNs=ns.clone();otherNs[0]++;var other=new TestChain(otherNs,genesis);
            reject(()->other.apply(other.propose(List.of(t))),"wrong chain transaction");reject(()->other.apply(block),"wrong chain block");
            ledger.apply(block);replica.apply(TestChain.Block.decode(wire));
            check(ledger.balance(a)==70&&ledger.balance(b)==50&&ledger.nextNonce(a)==1&&ledger.height()==1,"balance and nonce");
            check(Arrays.equals(ledger.tip(),replica.tip())&&replica.balance(b)==50,"deterministic replica");
            reject(()->ledger.apply(block),"block replay");reject(()->ledger.apply(ledger.propose(List.of(t))),"transaction replay");
            var good=TestChain.Transaction.sign(ledger.chainId(),alice,null,b,5,1);
            var overspend=TestChain.Transaction.sign(ledger.chainId(),alice,null,b,100,2);
            byte[] oldTip=ledger.tip();reject(()->ledger.apply(ledger.propose(List.of(good,overspend))),"atomic overspend");
            check(ledger.balance(a)==70&&ledger.balance(b)==50&&ledger.nextNonce(a)==1&&ledger.height()==1&&Arrays.equals(oldTip,ledger.tip()),"failed block leaves all state untouched");
            var returnTx=TestChain.Transaction.sign(ledger.chainId(),bob,null,a,10,0);
            ledger.apply(ledger.propose(List.of(good,returnTx)));check(ledger.balance(a)==75&&ledger.balance(b)==45&&ledger.nextNonce(a)==2&&ledger.nextNonce(b)==1,"ordered transfers");
            check(ledger.balance(a)+ledger.balance(b)==120,"conserved supply");
            // Deliberate synthetic clone: ledger detects reuse even if local-only wallet state is copied.
            Path clone=temp.resolve("clone");Files.createDirectory(clone);for(String f:List.of("wallet.bin","state.log"))Files.copy(temp.resolve("alice").resolve(f),clone.resolve(f));
            try(var cloned=MerkleWallet.open(clone)){
                var first=TestChain.Transaction.sign(ledger.chainId(),alice,null,b,1,2);
                var reused=TestChain.Transaction.sign(ledger.chainId(),cloned,null,b,2,3);
                check(first.leafIndex()==reused.leafIndex()&&first.verify()&&reused.verify(),"synthetic reused leaf fixture");
                ledger.apply(ledger.propose(List.of(first)));reject(()->ledger.apply(ledger.propose(List.of(reused))),"reused leaf despite fresh nonce");
                check(ledger.nextNonce(a)==3&&ledger.balance(a)==74,"reuse rejected");
            }
            // A valid but future-nonce transaction is rejected; wallet signing consumes an index anyway.
            var future=TestChain.Transaction.sign(ledger.chainId(),alice,null,b,1,10);
            reject(()->ledger.apply(ledger.propose(List.of(future))),"future nonce");
            for(int i=0;i<32;i++){
                byte[] malformed=flip(wire,wire.length-1-i);var m=TestChain.Block.decode(malformed);
                check(!m.transactions().getFirst().verify(),"mutated block signature "+i);
            }
            reject(()->ledger.propose(List.of()),"empty block");reject(()->ledger.propose(Collections.nCopies(257,t)),"too many transactions");
            byte[] returned=ledger.tip();returned[0]^=1;check(!Arrays.equals(returned,ledger.tip()),"defensive tip copy");
            System.out.printf("Passed %d v0.8 ledger checks (not a security proof).%n",checks);
        }finally{cleanup(temp);}
    }
}
