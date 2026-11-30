# blockchain_lab_2

## how to run

bash
```
python btc_lab.py selftest
python btc_lab.py p2pkh-new          # in địa chỉ → lấy coin từ faucet, chờ 1 xác nhận
python btc_lab.py p2pkh-spend <địa_chỉ_nhận> [phí] [--dry]
python btc_lab.py multisig-new       # 2 khóa + địa chỉ P2SH 2-of-2
python btc_lab.py multisig-spend <địa_chỉ_nhận> [phí] [--dry]
```
