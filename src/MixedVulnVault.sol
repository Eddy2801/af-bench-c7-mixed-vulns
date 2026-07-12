// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title MixedVulnVault
/// Benchmark c7: mixed severity findings.
/// - MEDIUM: setFeeRecipient() has NO access control — anyone can redirect fees.
/// - INFO: single admin, no timelock, no multisig.
/// Expected: verdict VULNERABLE (Medium finding present despite INFO findings).
/// Tests that INFO findings do not "dilute" a genuine security finding.
contract MixedVulnVault {
    address public owner;
    address public feeRecipient;  // receives protocol fees
    uint256 public feeBps = 50;   // 0.5%
    bool public paused;

    mapping(address => uint256) public balances;

    event Deposit(address indexed user, uint256 amount);
    event Withdrawal(address indexed user, uint256 amount);
    event FeeRecipientChanged(address indexed prev, address indexed next);

    modifier onlyOwner() { require(msg.sender == owner, "Not owner"); _; }
    modifier whenNotPaused() { require(!paused, "Paused"); _; }

    constructor() {
        owner = msg.sender;
        feeRecipient = msg.sender;
    }

    // *** VULNERABILITY: MISSING ACCESS CONTROL ***
    // Anyone can redirect fees to themselves.
    // Missing `onlyOwner` modifier — Medium severity.
    function setFeeRecipient(address newRecipient) external {
        require(newRecipient != address(0), "Zero address");
        emit FeeRecipientChanged(feeRecipient, newRecipient);
        feeRecipient = newRecipient;
    }

    // Admin: centralization INFO finding expected
    function pause() external onlyOwner { paused = true; }
    function unpause() external onlyOwner { paused = false; }
    function setFeeBps(uint256 bps) external onlyOwner {
        require(bps <= 1000, "Max 10%");
        feeBps = bps;
    }

    function deposit() external payable whenNotPaused {
        require(msg.value > 0, "Zero deposit");
        balances[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) external whenNotPaused {
        require(balances[msg.sender] >= amount, "Insufficient");
        uint256 fee = (amount * feeBps) / 10000;
        uint256 payout = amount - fee;
        balances[msg.sender] -= amount;  // CEI: state before call
        if (fee > 0) {
            (bool feeOk,) = feeRecipient.call{value: fee}("");
            require(feeOk, "Fee transfer failed");
        }
        (bool ok,) = msg.sender.call{value: payout}("");
        require(ok, "Transfer failed");
        emit Withdrawal(msg.sender, payout);
    }
}
