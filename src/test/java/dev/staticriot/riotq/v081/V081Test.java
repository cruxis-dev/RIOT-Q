package dev.staticriot.riotq.v081;

import dev.staticriot.riotq.v07.*;
import dev.staticriot.riotq.v08.*;
import java.nio.file.*;
import java.util.*;
import java.io.*;

/** Synthetic wallets only. No security proof. */
public final class V081Test {
    private static int checks;
    private static void check(boolean b,String label){if(!b)throw new AssertionError(label);checks++;}
    @FunctionalInterface interface Action{void run()throws Exception;}
    private static void rejects(Action a,String label)throws Exception{try{a.run();}catch(IOException|IllegalArgumentException|IllegalStateException e){checks++;return;}throw new AssertionError("accepted: "+label);}
    private static void erase(Path dir)throws IOException{try(var files=Files.walk(dir)){for(Path p:files.sorted(Comparator.reverseOrder()).toList())Files.deleteIfExists(p);}}
    private static final byte[] MSG={1,2,3};
    private static final char[] PASSWORD="disposable-research-password".toCharArray();
    private static void wallet(Path base)throws Exception{
        Path dir=base.resolve("encrypted"),file=dir.resolve("wallet.enc"),log=dir.resolve("state.log"),cpPath=base.resolve("cp.log");byte[] root,first,old;
        try(var w=MerkleWallet.createEncrypted(dir,2,true,PASSWORD)){
            root=w.publicKey();check(root.length==53,"root size");check(!Files.exists(dir.resolve("wallet.bin")),"no plaintext metadata");
            check(Files.size(file)==434,"encrypted file length"); // header 34 + seed/tree 384 + GCM 16
            var cp=FileCheckpoint.enroll(cpPath,root);old=Files.readAllBytes(log);
            rejects(()->FileCheckpoint.enroll(cpPath,root),"duplicate enrollment");rejects(()->w.sign(MSG,null),"checkpoint required");
            first=w.sign(MSG,cp);check(MerkleWallet.verify(root,MSG,first),"encrypted wallet signature");check(MerkleWallet.signatureIndex(first)==0,"first index");
        }
        rejects(()->{try(var w=MerkleWallet.open(dir)){}},"legacy open of encrypted wallet");
        rejects(()->{try(var w=MerkleWallet.openEncrypted(dir,"incorrect-password".toCharArray())){}},"wrong password");
        rejects(()->{try(var w=MerkleWallet.createEncrypted(dir,2,true,PASSWORD)){}},"overwrite wallet");
        byte[] original=Files.readAllBytes(file);
        for(int pos:new int[]{0,4,5,6,22,34,original.length-1}){
            byte[] bad=original.clone();bad[pos]^=1;Files.write(file,bad);
            rejects(()->{try(var w=MerkleWallet.openEncrypted(dir,PASSWORD)){}},"encrypted metadata mutation "+pos);
        }
        Files.write(file,Arrays.copyOf(original,original.length-1));rejects(()->{try(var w=MerkleWallet.openEncrypted(dir,PASSWORD)){}},"truncated metadata");Files.write(file,original);
        var cp=new FileCheckpoint(cpPath);
        byte[] latest=Files.readAllBytes(log);Files.write(log,old);
        try(var w=MerkleWallet.openEncrypted(dir,PASSWORD)){rejects(()->w.sign(MSG,cp),"restored journal");}
        Files.write(log,latest);
        try(var w=MerkleWallet.openEncrypted(dir,PASSWORD)){
            check(Arrays.equals(root,w.publicKey()),"cached root");check(w.nextIndex(cp)==1,"checkpoint persisted");
            rejects(()->cp.reserve(root,0),"stale CAS");rejects(()->new FileCheckpoint(base.resolve("absent")).nextIndex(root),"unknown checkpoint");
            for(int i=1;i<4;i++){byte[] sig=w.sign(MSG,cp);check(MerkleWallet.signatureIndex(sig)==i,"unique index");check(MerkleWallet.verify(root,MSG,sig),"reopen signature");}
            rejects(()->w.sign(MSG,cp),"exhausted wallet");
        }
        byte[] cpBytes=Files.readAllBytes(cpPath);byte[] badCp=cpBytes.clone();badCp[badCp.length-1]^=1;Files.write(cpPath,badCp);rejects(()->cp.nextIndex(root),"checkpoint corruption");Files.write(cpPath,cpBytes);
        Files.write(cpPath,new byte[]{1},StandardOpenOption.APPEND);rejects(()->cp.nextIndex(root),"checkpoint partial record");Files.write(cpPath,cpBytes);
        Files.write(log,new byte[]{1},StandardOpenOption.APPEND);rejects(()->{try(var w=MerkleWallet.openEncrypted(dir,PASSWORD)){}},"partial wallet journal");
        System.out.println("Encrypted wallet: password, cached tree, tampering, exhaustion and checkpoint tests passed");
    }
    private static void ledger(Path base)throws Exception{
        byte[] namespace=new byte[32];Path path=base.resolve("ledger.log");byte[] finalTip,firstTip;long firstLength;
        try(var sender=MerkleWallet.createEncrypted(base.resolve("sender"),3,false,PASSWORD);var receiver=MerkleWallet.createEncrypted(base.resolve("receiver"),1,false,PASSWORD)){
            String a=TestChain.address(sender.publicKey()),b=TestChain.address(receiver.publicKey());Map<String,Long> genesis=Map.of(a,8L);
            var replica=new TestChain(namespace,genesis);var parallel=new TestChain(namespace,genesis);
            try(var ledger=PersistentChain.create(path,namespace,genesis)){
                rejects(()->{try(var l=PersistentChain.open(path,namespace,genesis)){}},"exclusive ledger lock");
                rejects(()->{try(var l=PersistentChain.create(path,namespace,genesis)){}},"overwrite ledger");
                var txs=new ArrayList<TestChain.Transaction>();for(int i=0;i<4;i++)txs.add(TestChain.Transaction.sign(ledger.chainId(),sender,null,b,1,i));
                var block=ledger.propose(txs);long before=Files.size(path);
                byte[] damaged=txs.get(3).encode();damaged[damaged.length-1]^=1;
                var wrong=new ArrayList<>(txs);wrong.set(3,TestChain.Transaction.decode(damaged));
                rejects(()->ledger.apply(ledger.propose(wrong),4),"invalid parallel block");check(ledger.height()==0&&ledger.balance(a)==8&&Files.size(path)==before,"atomic rejection before append");
                ledger.apply(block,4);replica.apply(block);parallel.applyParallel(block,4);firstLength=Files.size(path);firstTip=ledger.tip();
                check(ledger.height()==1&&ledger.balance(a)==4&&ledger.balance(b)==4,"first balances");
                check(Arrays.equals(replica.tip(),parallel.tip())&&Arrays.equals(ledger.tip(),parallel.tip()),"serial/parallel identical tip");
                rejects(()->ledger.apply(block,4),"block replay");check(Files.size(path)==firstLength,"replay no append");
                rejects(()->ledger.apply(ledger.propose(List.of(txs.getFirst())),0),"worker bound");
            }
            try(var ledger=PersistentChain.openAtTip(path,namespace,genesis,firstTip)){
                check(ledger.height()==1&&ledger.nextNonce(a)==4,"replayed nonce");
                var txs=new ArrayList<TestChain.Transaction>();for(int i=4;i<8;i++)txs.add(TestChain.Transaction.sign(ledger.chainId(),sender,null,b,1,i));
                var block=ledger.propose(txs);ledger.apply(block,4);replica.apply(block);parallel.applyParallel(block,4);
                finalTip=ledger.tip();check(Arrays.equals(finalTip,replica.tip())&&Arrays.equals(finalTip,parallel.tip()),"second identical tip");check(ledger.height()==2&&ledger.balance(a)==0&&ledger.balance(b)==8,"second balances");
            }
            byte[] complete=Files.readAllBytes(path);
            try(var ledger=PersistentChain.openAtTip(path,namespace,genesis,finalTip)){check(ledger.height()==2&&ledger.balance(b)==8&&ledger.nextNonce(a)==8,"full replay");}
            rejects(()->{try(var l=PersistentChain.open(path,namespace,Map.of(a,9L))){}},"wrong genesis");
            Files.write(path,Arrays.copyOf(complete,complete.length-1));rejects(()->{try(var l=PersistentChain.open(path,namespace,genesis)){}},"partial ledger frame");
            byte[] corrupted=complete.clone();corrupted[corrupted.length-1]^=1;Files.write(path,corrupted);rejects(()->{try(var l=PersistentChain.open(path,namespace,genesis)){}},"ledger digest corruption");
            Files.write(path,Arrays.copyOf(complete,(int)firstLength));
            rejects(()->{try(var l=PersistentChain.openAtTip(path,namespace,genesis,finalTip)){}},"valid prefix with trusted tip");
            try(var l=PersistentChain.open(path,namespace,genesis)){check(l.height()==1,"unanchored valid-prefix rollback undetected as expected");}
            Files.write(path,complete);
        }
        System.out.println("Persistent ledger: serial/parallel parity, atomic rejection, replay, corruption and anchored rollback tests passed");
    }
    public static void main(String[] args)throws Exception{
        checks=0;Path tmp=Files.createTempDirectory("rq081-test-");try{wallet(tmp);ledger(tmp);System.out.println("Passed "+checks+" v0.8.1 hardening checks (not a security proof).");}finally{erase(tmp);}
    }
}
