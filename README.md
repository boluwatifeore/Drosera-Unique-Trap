# Drosera-Unique-Trap

My Trap Name: Delegatecall Upgrade Canary

Monitor (trigger): Watch for upcoming transactions (or on-chain state) that would cause a proxy contract to change its implementation address (i.e., upgradeTo / setImplementation calls).

Response: Emit an alert payload (and optionally call a safekeeper contract that temporarily disables upgrades on a companion module).


// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Minimal ITrap interface for Drosera-style PoCs
interface ITrap {
    function collect() external view returns (bytes memory);
    function shouldRespond(bytes calldata _collectOutput) external pure returns (bool);
}

/// @title Delegatecall Upgrade Canary Trap
/// @notice Monitors a proxy-like contract for recent implementation changes (upgradeTo)
/// PoC assumptions (mock-friendly):
///  - proxy implements: function implementation() external view returns (address);
///  - proxy exposes lastImplementationChangeBlock() external view returns (uint256);
///  - proxy optionally exposes owner()/admin() view helpers.
contract DelegatecallUpgradeCanary is ITrap {
    /// @notice the proxy to monitor (set once via initialize)
    address public proxy;

    /// @notice how many blocks after an implementation change we consider "recent/suspicious"
    uint256 public constant WINDOW_BLOCKS = 12;

    event Initialized(address indexed proxy);
    event Collected(address impl, uint256 lastChangeBlock, address admin, uint256 observedAtBlock);

    /// @notice initialize the trap with the proxy address (only once)
    function initialize(address _proxy) external {
        require(proxy == address(0), "already initialized");
        require(_proxy != address(0), "zero proxy");
        proxy = _proxy;
        emit Initialized(_proxy);
    }

    /// @notice collect current proxy state: implementation address, last change block, admin/owner
    /// Returns abi.encode(implementation, lastChangeBlock, admin, observedAtBlock)
    function collect() external view override returns (bytes memory) {
        require(proxy != address(0), "not initialized");

        address impl = address(0);
        uint256 lastChangeBlock = 0;
        address admin = address(0);

        // implementation()
        (bool ok1, bytes memory r1) = proxy.staticcall(abi.encodeWithSignature("implementation()"));
        if (ok1 && r1.length >= 32) {
            impl = abi.decode(r1, (address));
        }

        // lastImplementationChangeBlock()
        (bool ok2, bytes memory r2) = proxy.staticcall(abi.encodeWithSignature("lastImplementationChangeBlock()"));
        if (ok2 && r2.length >= 32) {
            lastChangeBlock = abi.decode(r2, (uint256));
        }

        // try owner() then admin()
        (bool ok3, bytes memory r3) = proxy.staticcall(abi.encodeWithSignature("owner()"));
        if (ok3 && r3.length >= 32) {
            admin = abi.decode(r3, (address));
        } else {
            (bool ok4, bytes memory r4) = proxy.staticcall(abi.encodeWithSignature("admin()"));
            if (ok4 && r4.length >= 32) {
                admin = abi.decode(r4, (address));
            }
        }

        emit Collected(impl, lastChangeBlock, admin, block.number);
        return abi.encode(impl, lastChangeBlock, admin, block.number);
    }

    /// @notice shouldRespond returns true when the proxy recorded an implementation change
    /// and that change occurred within WINDOW_BLOCKS of observation (rapid upgrade).
    /// _collectOutput must be the bytes returned by collect().
    function shouldRespond(bytes calldata _collectOutput) external pure override returns (bool) {
        (address impl, uint256 lastChangeBlock, address admin, uint256 observedAtBlock) =
            abi.decode(_collectOutput, (address, uint256, address, uint256));

        // No implementation change recorded
        if (lastChangeBlock == 0) return false;

        // observedAtBlock should be >= lastChangeBlock; defensive check
        if (observedAtBlock < lastChangeBlock) return false;

        // If the change happened within WINDOW_BLOCKS of observation -> suspicious
        if (observedAtBlock - lastChangeBlock <= WINDOW_BLOCKS) {
            return true;
        }

        return false;
    }
}
