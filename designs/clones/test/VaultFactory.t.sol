// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import "../src/VaultFactory.sol";

contract Probe {
    uint256 public value;
    function store(uint256 next) external { value = next; }
    function who() external view returns (address) { return address(this); }
}
contract OtherCreator {
    function create(VaultFactory f, bytes32 label) external returns (address) { return f.create(label); }
}
contract VaultFactoryTest {
    function testFuzzDelegatesWithIsolatedState(uint128 x, uint128 y) public {
        Probe impl = new Probe();
        VaultFactory f = new VaultFactory(address(impl));
        Probe a = Probe(f.create("first"));
        Probe b = Probe(f.create("second"));
        require(a.who() == address(a) && b.who() == address(b));
        require(address(a) == f.predict(address(this),"first") && address(a).code.length == 45);
        a.store(x);
        b.store(y);
        require(a.value()==x && b.value()==y && impl.value()==0);
    }

    function testCallerNamespaceAndDuplicate() public {
        VaultFactory f = new VaultFactory(address(new Probe()));
        OtherCreator other = new OtherCreator();
        address theirs = other.create(f,"test");
        address mine = f.create("test");
        require(theirs == f.predict(address(other),"test") && mine != theirs);
        (bool ok,) = address(f).call(abi.encodeCall(f.create,(bytes32("test"))));
        require(!ok);
    }

    function testRejectsEmptyImplementation() public {
        try new VaultFactory(address(1)) { revert("accepted empty code"); } catch {}
    }
}
