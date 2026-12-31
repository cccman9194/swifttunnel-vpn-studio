#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
core/selfhost_generator.py — Oracle Cloud Always Free (평생 무료 · 월 10TB · 1Gbps급)
및 Ubuntu VPS용 1클릭 고속 WireGuard 개인 VPN 서버 자동 구축 스크립트 생성기
"""

from typing import Dict, Any


def generate_wireguard_server_script(
    port: int = 51820,
    dns_servers: str = "1.1.1.1, 1.0.0.1",
    client_name: str = "SwiftTunnel-PC",
    subnet_prefix: str = "10.66.66",
    enable_bbr: bool = True,
) -> Dict[str, Any]:
    """
    Oracle Cloud Always Free (ARM Ampere A1 / AMD Micro, Ubuntu 22.04/24.04) 및
    일반 Ubuntu/Debian VPS에서 1회 실행으로 고속 WireGuard 서버 + 클라이언트 .conf 생성.
    """
    port = max(1024, min(65535, int(port or 51820)))
    dns_clean = (dns_servers or "1.1.1.1, 1.0.0.1").strip()
    cname = "".join(c for c in (client_name or "SwiftTunnel-PC") if c.isalnum() or c in "-_")[:32] or "SwiftTunnel-PC"
    bbr_block = (
        """
echo "[3/6] TCP BBR 초고속 네트워크 혼잡제어 활성화..."
cat <<'EOF' > /etc/sysctl.d/99-swifttunnel-bbr.conf
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
sysctl --system >/dev/null
"""
        if enable_bbr
        else """
echo "[3/6] IP 포워딩 활성화..."
echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-swifttunnel-fwd.conf
sysctl --system >/dev/null
"""
    )

    script = f"""#!/usr/bin/env bash
# =============================================================================
# SwiftTunnel Personal High-Speed WireGuard Server Auto-Installer
# 권장 환경: Oracle Cloud Always Free (Ubuntu 22.04/24.04 — 평생 무료 월 10TB!)
# 실행 방법: sudo bash setup_swifttunnel_wg.sh
# =============================================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "오류: root 권한(sudo bash setup_swifttunnel_wg.sh)으로 실행해 주세요."
  exit 1
fi

WG_PORT="{port}"
WG_DNS="{dns_clean}"
CLIENT_NAME="{cname}"
SUBNET="{subnet_prefix}"
DEFAULT_NIC=$(ip -4 route ls | awk '/default/ {{print $5; exit}}')
PUBLIC_IP=$(curl -4 -s --max-time 6 https://api.ipify.org || curl -4 -s --max-time 6 https://ifconfig.me)

echo "[1/6] 패키지 설치 (wireguard, qrencode, iptables-persistent)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq wireguard wireguard-tools qrencode curl iptables

echo "[2/6] WireGuard 암호화 키페어 생성..."
umask 077
mkdir -p /etc/wireguard/clients
SERVER_PRIV=$(wg genkey)
SERVER_PUB=$(echo "$SERVER_PRIV" | wg pubkey)
CLIENT_PRIV=$(wg genkey)
CLIENT_PUB=$(echo "$CLIENT_PRIV" | wg pubkey)
CLIENT_PSK=$(wg genpsk)
{bbr_block}
echo "[4/6] /etc/wireguard/wg0.conf 작성 (NIC=$DEFAULT_NIC, PORT=$WG_PORT)..."
cat <<EOF > /etc/wireguard/wg0.conf
[Interface]
Address = ${{SUBNET}}.1/24
ListenPort = ${{WG_PORT}}
PrivateKey = ${{SERVER_PRIV}}
MTU = 1420
PostUp = iptables -I INPUT -p udp --dport ${{WG_PORT}} -j ACCEPT; iptables -I FORWARD -i wg0 -j ACCEPT; iptables -I FORWARD -o wg0 -j ACCEPT; iptables -t nat -A POSTROUTING -o ${{DEFAULT_NIC}} -j MASQUERADE
PostDown = iptables -D INPUT -p udp --dport ${{WG_PORT}} -j ACCEPT; iptables -D FORWARD -i wg0 -j ACCEPT; iptables -D FORWARD -o wg0 -j ACCEPT; iptables -t nat -D POSTROUTING -o ${{DEFAULT_NIC}} -j MASQUERADE

[Peer]
# ${{CLIENT_NAME}}
PublicKey = ${{CLIENT_PUB}}
PresharedKey = ${{CLIENT_PSK}}
AllowedIPs = ${{SUBNET}}.2/32
EOF

echo "[5/6] 방화벽(Oracle iptables / ufw) 포트 개방 및 서비스 기동..."
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow "${{WG_PORT}}/udp" >/dev/null
fi
iptables -I INPUT -p udp --dport "${{WG_PORT}}" -j ACCEPT || true

systemctl enable wg-quick@wg0 >/dev/null 2>&1
systemctl restart wg-quick@wg0

CLIENT_CONF="/etc/wireguard/clients/${{CLIENT_NAME}}.conf"
cat <<EOF > "${{CLIENT_CONF}}"
[Interface]
PrivateKey = ${{CLIENT_PRIV}}
Address = ${{SUBNET}}.2/32
DNS = ${{WG_DNS}}
MTU = 1420

[Peer]
PublicKey = ${{SERVER_PUB}}
PresharedKey = ${{CLIENT_PSK}}
Endpoint = ${{PUBLIC_IP}}:${{WG_PORT}}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
EOF

echo ""
echo "============================================================================="
echo "[6/6] 설치 완료! 아래 클라이언트 설정을 SwiftTunnel VPN Studio에 가져오세요!"
echo "파일 위치: ${{CLIENT_CONF}}"
echo "============================================================================="
echo ""
cat "${{CLIENT_CONF}}"
echo ""
echo "--- 모바일(Android/iOS) WireGuard 앱용 QR 코드 ---"
qrencode -t ansiutf8 < "${{CLIENT_CONF}}" || true
"""

    guide_steps = [
        {
            "step": 1,
            "title": "Oracle Cloud 무료 계정 & 인스턴스 생성 (평생 무료 · 월 10TB)",
            "desc": "cloud.oracle.com에서 원하는 리전(서울·도쿄·싱가포르·미국 등) 선택 → Compute Instance 생성 → Image: Ubuntu 24.04 Minimal → Shape: VM.Standard.A1.Flex (Always Free, 최대 4 OCPU / 24GB RAM, 아웃바운드 월 10TB 무료).",
        },
        {
            "step": 2,
            "title": f"Oracle VCN 방화벽에서 UDP {port} 포트 열기",
            "desc": f"인스턴스 상세 → Subnet → Default Security List → Add Ingress Rules → Source CIDR: 0.0.0.0/0, IP Protocol: UDP, Destination Port Range: {port} 추가.",
        },
        {
            "step": 3,
            "title": "SSH 접속 후 자동 구축 스크립트 1회 실행",
            "desc": "생성된 서버에 SSH로 접속한 뒤, 아래 '스크립트 저장/복사'로 만든 setup_swifttunnel_wg.sh를 올리고 `sudo bash setup_swifttunnel_wg.sh` 실행 (약 20초 소요, BBR 초고속 튜닝 자동 적용).",
        },
        {
            "step": 4,
            "title": "출력된 .conf 설정을 SwiftTunnel에 바로 붙여넣기",
            "desc": "터미널에 출력된 [Interface] ~ [Peer] 설정을 복사해 이 앱의 '개인 전용선 → 텍스트로 즉시 등록' 또는 .conf 파일로 가져오기 하면 1Gbps급 나만의 무제한 VPN 완성!",
        },
    ]

    return {
        "port": port,
        "dns": dns_clean,
        "client_name": cname,
        "script": script,
        "guide_steps": guide_steps,
    }
