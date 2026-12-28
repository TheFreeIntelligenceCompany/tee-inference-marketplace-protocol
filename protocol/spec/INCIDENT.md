# When approved software is broken

For the creator, or whoever controls the Safe that owns the blocklist. Run the commands from `protocol/`, with
`TIMP_RPC_URL` set.

Block when approved software can show a prompt to somebody, sign a wrong answer, or lose money. If machines are only
slow or down, do nothing: buyers' programs move to other machines by themselves.

## 1. Find the entry

Give every policy file that was ever published, because buyers still use old ones:

    timp market software --policy policy.json --policy policy-old.json

Each line has an ID, its state and its name. Block the narrowest entry that covers the fault:

| Fault in | Entry | Who stops |
| --- | --- | --- |
| The provider program or its settings | The version of the model. If several models use it, all of them | Machines with this version |
| The base system of the machine | The platform | All machines with it |
| A GPU driver or its firmware | The GPU profile | All machines with it |

## 2. Block it

    timp market software --policy policy.json --policy policy-old.json --block ID

This sends nothing. It prints `To`, `Value` and `Data`. Read the names that it lists, then paste the three values into
the transaction builder of the Safe, and let the owners sign. **Blocking cannot be undone.**

## 3. Verify

    timp market software --policy policy.json --policy policy-old.json

The entry says `BLOCKED`. Then look at what buyers can still use:

    timp market check --all MODEL --policy policy.json

It exits with an error if no listing passes. Running buyers' programs stop using the software within about a minute. A
request whose prompt has left already is finished and paid.

## 4. Publish the repair

1. Release a repaired image, and write a policy with it, as in steps 4 and 5 of [LAUNCH.md](LAUNCH.md).
2. Take the blocked version out of the new policy, and publish the file where buyers get it.
3. Tell buyers and providers that they need the new file, and why. Nothing announces it on the chain.
4. Providers follow [Moving to a new software version](MARKET.md#moving-to-a-new-software-version). They keep the
   blocked version in their own policy file until their machine is drained, because `drain`, `earnings` and the keeper
   check the machine against it.

## What cannot be stopped

- **Payments.** Finished jobs are still settled, deposits come back at their deadline, and bonds can be withdrawn. No
  contract has a pause or an owner who could take money.
- **A buyer whose policy has no blocklist, or whose blockchain node lies.** On Base mainnet the client refuses a policy
  without a blocklist.
- **Prompts that were sent before the block.**
- **A fault in a contract.** Contracts cannot be changed. Deploy new ones, publish a policy that names them, block all
  software in the old policies, and tell everybody to withdraw. See "New versions" in [STORIES.md](STORIES.md).
- **A fault in the buyer's program.** Release a new version of the package. Blocking all software of the policy stops
  the old one meanwhile.

## If a key of the Safe is stolen

Replace that owner in the Safe at once. With a threshold of two, the thief can do nothing alone.

With enough keys, a thief controls the Safe. Through the blocklist, the thief can only block software, for ever. The
thief cannot approve software, or take deposits, earnings or bonds. If the same Safe receives the fees, or if the Safe
that receives them is the stolen one, the thief takes the fees that wait and all later ones. Fee recipients cannot be
changed.

To get buyers going again, replace the blocklist. The market and payment contracts do not name it, so they stay.

1. Make a new Safe.
2. Deploy a new blocklist that it owns, from `protocol/contracts`. `forge` asks for the deployer's key:

       forge create src/SoftwareBlocklist.sol:SoftwareBlocklist --rpc-url $TIMP_RPC_URL \
         --interactive --broadcast --constructor-args 0xNEW_SAFE

3. Check the owner:

       cast call 0xNEW_BLOCKLIST "owner()(address)" --rpc-url $TIMP_RPC_URL

4. In a copy of the policy file, set `blocklist` to the new address. Leave out any software that was blocked for a real
   fault. Make a new copy of the deployment's record for later policies, too. Set
   `software_blocklist`, `software_blocklist_tx`, `software_blocklist_block` and `blocklist_owner` in it to the new values.
5. Check it. Every line says `approved`. Give only policy files that name the new blocklist.

       timp market software --policy policy-new.json

6. Publish the file, and tell buyers and providers to use it. Machines do not restart for this. Buyers with the old file
   stay blocked.

## Retiring a market

No contract can be switched off. Others can still register and deposit with their own policy files.

1. Announce a date, and where the replacement is, if there is one. Nothing announces it on the chain.
2. Ask providers to drain, collect, `exit` and, 7 days later, `withdraw`, as in [Leaving](MARKET.md#leaving). Keepers
   run until the last machine is drained.
3. Ask buyers to follow [Leaving as a buyer](MARKET.md#leaving-as-a-buyer), or to change their policy file.
4. Block the software, if buyers who did not read the announcement should stop. List the IDs, then print the
   transaction for the Safe. It cannot be undone.

       timp market software --policy policy.json
       timp market software --policy policy.json --block ID1 ID2

5. Collect your fees. The command prints two transactions, see [LAUNCH.md](LAUNCH.md#collecting-the-fees).

       timp market fees --policy policy.json

Deposits still return, and finished jobs are still settled.
