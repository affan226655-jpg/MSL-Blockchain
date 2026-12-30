// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import "@openzeppelin/contracts/token/ERC1155/ERC1155.sol";

struct Terms {
    string name;
    string symbol;
    string uri;
    bytes32 logo;
    uint8 decimals;
    uint8 kind;
    uint8 flags;
    uint16 feeBps;
    uint128 initial;
    uint128 cap;
    address reviewer;
}

// The owner and optional independent reviewer are permanent. Approvals cover
// exactly one action, including its recipient, amount and sequence.
abstract contract Controls {
    address public owner;
    address public reviewer;
    uint8 public permissions;
    uint256 public issued;
    uint256 public ceiling;
    uint256 public sequence;
    bytes32 public approval;
    bool public paused;
    mapping(address => bool) public frozen;
    string internal base;
    bytes32 public logo;
    uint8 public profile;
    event Decision(uint256 indexed sequence, bytes32 action);
    event Approved(bytes32 action);
    constructor(Terms memory t) payable {
        require(bytes(t.name).length>0 && bytes(t.name).length<=48 && bytes(t.uri).length<=160);
        bytes memory sym=bytes(t.symbol);
        require(sym.length>=2 && sym.length<=12 && keccak256(sym)!=keccak256("MSL"));
        for(uint i=0;i<sym.length;i++) require((sym[i]>="A"&&sym[i]<="Z")||(sym[i]>="0"&&sym[i]<="9"));
        require(t.decimals<=18 && t.initial>0 && t.initial<=t.cap && t.flags<16 && t.feeBps<=500);
        require(t.flags&1!=0 || t.cap==t.initial);
        require(t.reviewer!=msg.sender);
        owner=msg.sender; reviewer=t.reviewer; permissions=t.flags;
        issued=t.initial; ceiling=t.cap; base=t.uri; logo=t.logo; profile=t.kind;
        require(msg.value==(t.kind==5 ? 1 ether : 10 ether));
        (bool paid,)=address(0x0802).call{value:msg.value}("");
        require(paid);
    }
    function permit(bytes32 action) external {
        require(msg.sender==reviewer && reviewer!=address(0));
        approval=action;
        emit Approved(action);
    }
    function decide(uint8 op,address account,uint256 id,uint256 amount) external {
        require(msg.sender==owner);
        bytes32 key=keccak256(abi.encode(block.chainid,address(this),sequence,op,account,id,amount));
        require(reviewer==address(0)||approval==key);
        approval=0;
        emit Decision(sequence++,key);
        if(op==1){
            require(permissions&1!=0 && amount>0 && amount<=ceiling-issued);
            issued+=amount;
            issue(account,id,amount);
        } else if(op==2){
            require(permissions&4!=0 && account!=address(0) && amount<=1);
            frozen[account]=amount==1;
        } else {
            require(op==3 && permissions&8!=0 && amount<=1);
            paused=amount==1;
        }
    }
    function issue(address to,uint256 id,uint256 amount) internal virtual;
    function checkMove(address from,address to) internal view {
        require(!paused && !frozen[from] && !frozen[to] && !frozen[msg.sender]);
        if(to==address(0)) require(permissions&2!=0);
    }
}

contract Fungible is ERC20,Controls {
    uint8 private precision;
    uint16 public feeBps;
    constructor(Terms memory t) payable ERC20(t.name,t.symbol) Controls(t) {
        require(t.kind>=1 && t.kind<=4);
        precision=t.decimals;feeBps=t.feeBps;
        _mint(msg.sender,t.initial);
    }
    function decimals() public view override returns(uint8){return precision;}
    function burn(uint256 n) external {_burn(msg.sender,n);}
    function issue(address to,uint256 id,uint256 amount) internal override {require(id==0);_mint(to,amount);}
    // Optional issuer transfer charge. This never pays for gas.
    function _update(address from,address to,uint256 n) internal override {
        checkMove(from,to);
        if(from!=address(0)&&to!=address(0)&&feeBps!=0&&from!=owner&&to!=owner){
            require(!frozen[owner]);
            uint256 fee=n*feeBps/10000;
            if(fee!=0){super._update(from,owner,fee);n-=fee;}
        }
        super._update(from,to,n);
    }
}

contract Collectible is ERC721,Controls {
    constructor(Terms memory t) payable ERC721(t.name,t.symbol) Controls(t){
        require(t.kind==5 && t.feeBps==0 && t.initial==1 && t.decimals==0);
        _mint(msg.sender,1);
    }
    function _baseURI() internal view override returns(string memory){return base;}
    function burn(uint256 id) external {require(ownerOf(id)==msg.sender);_burn(id);}
    function issue(address to,uint256 id,uint256 amount) internal override {require(amount==1 && id==issued);_mint(to,id);}
    function _update(address to,uint256 id,address auth) internal override returns(address){
        checkMove(_ownerOf(id),to);
        return super._update(to,id,auth);
    }
}

contract MultiAsset is ERC1155,Controls {
    string public name;
    string public symbol;
    constructor(Terms memory t) payable ERC1155(t.uri) Controls(t){
        require(t.kind==6 && t.feeBps==0 && t.decimals==0);
        name=t.name;symbol=t.symbol;
        _mint(msg.sender,1,t.initial,"");
    }
    function burn(uint256 id,uint256 n) external {_burn(msg.sender,id,n);}
    function issue(address to,uint256 id,uint256 amount) internal override {_mint(to,id,amount,"");}
    function _update(address from,address to,uint256[] memory ids,uint256[] memory amounts) internal override{
        checkMove(from,to);
        super._update(from,to,ids,amounts);
    }
}
