# What gets checked

A listing is only an advertisement. Before your program sends money or a prompt, it checks the machine itself. A machine that fails any check gets nothing.

The provider's machine is a **confidential virtual machine**: the processor keeps its memory closed to the person who runs the server. It can sign a report of what runs inside. That report is called an **attestation**.

## When it checks

Your program checks a machine before it first sends anything to it. It does not repeat the whole check for each request. While `timp up` runs, a request that comes more than five minutes after the last check starts a new one in the background. A check that passed is used for at most 24 hours. Until then every connection must use the key that the check proved.

## Hardware

- Intel's signature on the report is required. There is no option to skip it.
- The platform must be one that your policy lists. A policy can also list the exact processors that it accepts.
- The report covers the keys of your connection, so a report copied from another machine fails.

## Software

- The machine's start log must match the signed report.
- The log must show exactly the software that your policy approves. Only the provider's payment address and prices may differ.
- The machine must start with an empty disk, so nothing left from an earlier start can run next to the approved software.
- Each start makes new secret keys inside the machine.
- On Base the policy names a **blocklist**, a contract that can end the approval of software that turns out to be broken. It can only block. It cannot approve software or take money.

## GPU

Your computer checks NVIDIA's signed GPU report with `nvattest`. The GPU model, driver and firmware must be ones that your policy lists. On Base a policy must list GPUs.

## Price and payment address

The price and the payment address inside the machine must equal the listing. A provider cannot list a low price and charge a high one.

## What the checks do not prove

- **A server owner with physical access.** Published attacks with special memory hardware can take signing keys out of this kind of processor. An owner who does that could fake every check above. A policy that lists known processors, for example in named data centres, limits this. Without that list, you trust that the owner has not tampered with the hardware.
- **Which GPU wrote an answer.** The checks prove that a genuine approved GPU answered inside this machine. They do not prove that it produced a given answer.
- **Answer quality.** They prove which model and software ran, not that an answer is good.
- **Live text before its end.** Text that streams in is not signed until it is complete. If it matters, wait for the finish reason before your program acts on it.
- **A dishonest blockchain node** can hide listings, show old ones, or hide that software was blocked. Use a node that you trust.
- **Bonds are not insurance.** A provider's bond is never taken away and does not repay you. It only makes fake listings costly. Somebody who locks more than everyone else can slow a new buyer's search. A fake machine still cannot pass.
- **The issuer of USDC** can pause the token or block a contract. Money in it then stays locked until the issuer reverses that.
- **Network attacks on a provider** are handled by moving to another provider, not by the protocol.
- **Privacy over time.** Paid answers stay on the chain, encrypted. Whoever gets your reader key later can open them. The wallet file on your computer, `~/.timp/wallet.db`, holds them as plain text.
