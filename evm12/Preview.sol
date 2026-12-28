// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
/// Disposable execution sample. No relationship to native MSL balances.
contract Preview is ERC20 {
    constructor() ERC20("MSL Simulation Only", "DEMO") {
        _mint(msg.sender, 1000 * 10 ** decimals());
    }
    function decimals() public pure override returns (uint8) {return 8;}
}
