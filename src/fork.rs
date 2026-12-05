//! The fork: a LiteSVM with signature checks off, plus an attacker key. With checks off, a
//! forged (all-zero) ed25519 signature is accepted, which is the power a quantum attacker has.
use litesvm::LiteSVM;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signature::Signature;
use solana_signer::Signer;
use solana_transaction::{Message, Transaction};

pub struct Fork {
    pub svm: LiteSVM,
    pub attacker: Keypair,
}

impl Fork {
    /// Copy `base` (the caller's state is untouched) and fund an attacker.
    pub fn new(base: &LiteSVM) -> Self {
        let mut svm = base.clone().with_sigverify(false);
        let attacker = Keypair::new();
        svm.airdrop(&attacker.pubkey(), 10_000_000_000).expect("fund attacker");
        Fork { svm, attacker }
    }

    /// Send as the attacker (fee payer, real signature). Every other signer is forged.
    pub fn send(&mut self, ixs: &[Instruction]) -> Result<(), String> {
        self.svm.expire_blockhash();
        let msg = Message::new_with_blockhash(ixs, Some(&self.attacker.pubkey()), &self.svm.latest_blockhash());
        let mut tx = Transaction::new_unsigned(msg);
        let n = tx.message.header.num_required_signatures as usize;
        tx.signatures = vec![Signature::default(); n];
        tx.signatures[0] = self.attacker.sign_message(&tx.message_data());
        self.svm.send_transaction(tx).map(|_| ()).map_err(|e| format!("{:?}", e.err))
    }
}
