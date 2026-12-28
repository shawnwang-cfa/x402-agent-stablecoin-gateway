# Live On-Chain Proof — XRPL Testnet (`RLUSD` + `x402`)

- **Network**: `xrpl:testnet` (`https://s.altnet.rippletest.net:51234`)
- **Currency Encoding**: `RLUSD` (`524C555344000000000000000000000000000000`)
- **Executed**: `2026-12-28 05:30 UTC`
- **Security**: Ephemeral wallets generated strictly in memory — **zero private keys or seeds stored anywhere in this repository**.

## Public Accounts

| Role | Address | Explorer |
| :--- | :--- | :--- |
| **issuer** | `rfBpzZ8EPPoLBrPmv7mnoWqn9CZ6jAfLSC` | [View Account](https://testnet.xrpl.org/accounts/rfBpzZ8EPPoLBrPmv7mnoWqn9CZ6jAfLSC) |
| **merchant** | `r48v13MnCf3tVfgPTcvNMmD3bW3DmsXF9f` | [View Account](https://testnet.xrpl.org/accounts/r48v13MnCf3tVfgPTcvNMmD3bW3DmsXF9f) |
| **agent_vault** | `rpUcXuhHvwL1iSqrMSYRmWgPD6F6xYeu6X` | [View Account](https://testnet.xrpl.org/accounts/rpUcXuhHvwL1iSqrMSYRmWgPD6F6xYeu6X) |
| **rogue_agent** | `ra7Tkk1CkJPEYRu3WGzfHhR2PGnGJqeM3e` | [View Account](https://testnet.xrpl.org/accounts/ra7Tkk1CkJPEYRu3WGzfHhR2PGnGJqeM3e) |

## Validated On-Chain Transactions (`tesSUCCESS`)

| Step | Type | Amount / Flag | Ledger | Tx Hash (Clickable Proof) | Notes |
| :--- | :---: | :---: | ---: | :--- | :--- |
| `issuer_enable_default_ripple` | `AccountSet` | `-` | `855558` | [`B20495CBD9...D13C61`](https://testnet.xrpl.org/transactions/B20495CBD9830A0690D97E38D771F4A037284F74E9E4D2568B1BAC2F2CD13C61) | Enable DefaultRipple so issued RLUSD flows between agent and merchant wallets. |
| `issuer_enable_clawback` | `AccountSet` | `-` | `855560` | [`9C93ECA04C...706027`](https://testnet.xrpl.org/transactions/9C93ECA04C184E1EF340FA322DF031BA99CB25B85650A25CA09FEEEB82706027) | Enable compliance Clawback flag prior to trustline creation. |
| `merchant_trustline` | `TrustSet` | `limit 1,000,000 RLUSD` | `855562` | [`6A4161F28B...ABE41D`](https://testnet.xrpl.org/transactions/6A4161F28B27848C8E5E17C5FFCE1EF2CC32424D3CB9C1AA7491C8D648ABE41D) | Create RLUSD (40-hex currency code) trustline to issuer rfBpzZ8EPPoLBrPmv7mnoWqn9CZ6jAfLSC. |
| `agent_vault_trustline` | `TrustSet` | `limit 1,000,000 RLUSD` | `855564` | [`EE624324AA...E8E3B5`](https://testnet.xrpl.org/transactions/EE624324AACA28619C05DB0ADE8FB87F71066837A57C96C672E83CF283E8E3B5) | Create RLUSD (40-hex currency code) trustline to issuer rfBpzZ8EPPoLBrPmv7mnoWqn9CZ6jAfLSC. |
| `rogue_agent_trustline` | `TrustSet` | `limit 1,000,000 RLUSD` | `855566` | [`ED5492C61B...65594D`](https://testnet.xrpl.org/transactions/ED5492C61B117F04038C97407AAF8240617AA747E80C83F2A2401F063F65594D) | Create RLUSD (40-hex currency code) trustline to issuer rfBpzZ8EPPoLBrPmv7mnoWqn9CZ6jAfLSC. |
| `primary_rlusd_mint` | `Payment` | `10,000.00 RLUSD` | `855568` | [`E144EF11AE...BA8EB2`](https://testnet.xrpl.org/transactions/E144EF11AE2273FC933F2A0B99494A5AC00DBD6CCADEED3F34600670F0BA8EB2) | Issuer mints initial RLUSD working budget to AI Agent vault. |
| `x402_direct_settlement` | `Payment` | `2.50 RLUSD` | `855570` | [`D932F8FFE0...D8BC96`](https://testnet.xrpl.org/transactions/D932F8FFE02AF67D2AB4642D0B035F8E7A0ACBA00428BEE752636FD8D2D8BC96) | Direct x402 invoice settlement bound to SHA-256 memo (chl_live_xrpl_001). |
| `x402_batched_tab_net_settlement` | `Payment` | `12.50 RLUSD` | `855572` | [`27311D27A6...D96769`](https://testnet.xrpl.org/transactions/27311D27A6C0BE8A15DE34B209975C1DE71CE0FF9EEA1DEB618BD523EAD96769) | Net L1 settlement compressing 50 x $0.25 off-chain Ed25519 tool calls into 1 tx (98% reduction). |
| `compliance_individual_freeze` | `TrustSet` | `TF_SET_FREEZE` | `855574` | [`EADFC14276...B1CCF3`](https://testnet.xrpl.org/transactions/EADFC142767C49515F0ED5BBF323F6C565D49684BAEA5655A5BDFE696AB1CCF3) | Issuer freezes rogue agent (ra7Tkk1CkJPEYRu3WGzfHhR2PGnGJqeM3e) RLUSD trustline on-chain. |
