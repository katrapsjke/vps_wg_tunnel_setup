#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'Ошибка: %s\n' "$1" >&2
    exit 1
}

valid_ipv4_cidr() {
    local octet_pattern='(0|[1-9][0-9]{0,2})'
    local cidr_pattern="^${octet_pattern}\.${octet_pattern}\.${octet_pattern}\.${octet_pattern}/(0|[1-9][0-9]?)$"
    local octet

    [[ $1 =~ $cidr_pattern ]] || return 1
    for octet in "${BASH_REMATCH[@]:1:4}"; do
        (( octet <= 255 )) || return 1
    done
    (( BASH_REMATCH[5] <= 32 ))
}

script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
env_file="$script_dir/.env"
[[ -f $env_file && -r $env_file ]] || fail "Не удалось прочитать $env_file"

required_settings=(KEENETIC_PUBLIC_KEY KEENETIC_ENDPOINT KEENETIC_PORT
    VPS_WG_ADDRESS KEENETIC_WG_ADDRESS HOME_LAN WG_INTERFACE WAN_INTERFACE)
unset "${required_settings[@]}" EXTRA_LAN

# Поддерживаем обычные пары ИМЯ=значение и комментарии, включая CRLF из Windows.
line_number=0
assignment_pattern='^[[:blank:]]*([A-Z_][A-Z0-9_]*)[[:blank:]]*=[[:blank:]]*([^[:blank:]#]*)[[:blank:]]*(#.*)?$'
while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}
    if (( ++line_number == 1 )); then
        line=${line#$'\xef\xbb\xbf'}
    fi
    [[ $line =~ ^[[:blank:]]*(#.*)?$ ]] && continue
    [[ $line =~ $assignment_pattern ]] || fail "$env_file, строка $line_number: ожидается ИМЯ=значение"
    name=${BASH_REMATCH[1]}
    value=${BASH_REMATCH[2]}

    case $name in
        KEENETIC_PUBLIC_KEY|KEENETIC_ENDPOINT|KEENETIC_PORT|VPS_WG_ADDRESS|KEENETIC_WG_ADDRESS|HOME_LAN|EXTRA_LAN|WG_INTERFACE|WAN_INTERFACE) ;;
        *) fail "$env_file, строка $line_number: неизвестная переменная $name" ;;
    esac
    [[ ! -v $name ]] || fail "$env_file, строка $line_number: $name уже задана"
    case $value in
        \"*\"|\'*\') value=${value:1:${#value}-2} ;;
    esac
    printf -v "$name" '%s' "$value"
done < "$env_file"

for name in "${required_settings[@]}"; do
    [[ -n ${!name:-} ]] || fail "Заполни $name в $env_file"
done
EXTRA_LAN=${EXTRA_LAN:-}

[[ $KEENETIC_PUBLIC_KEY =~ ^[A-Za-z0-9+/]{43}=$ ]] || fail "Укажи публичный ключ Keenetic в KEENETIC_PUBLIC_KEY"
[[ $KEENETIC_PORT =~ ^[1-9][0-9]{0,4}$ ]] && (( KEENETIC_PORT <= 65535 )) ||
    fail "KEENETIC_PORT должен быть в диапазоне от 1 до 65535"

if [[ $KEENETIC_ENDPOINT =~ ^[0-9.]+$ ]]; then
    valid_ipv4_cidr "$KEENETIC_ENDPOINT/32" || fail "Неверный IPv4-адрес в KEENETIC_ENDPOINT"
else
    hostname_label='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    [[ $KEENETIC_ENDPOINT =~ ^($hostname_label\.)*$hostname_label\.?$ ]] ||
        fail "Укажи IPv4-адрес или DNS-имя в KEENETIC_ENDPOINT"
fi

for name in VPS_WG_ADDRESS KEENETIC_WG_ADDRESS HOME_LAN EXTRA_LAN; do
    [[ $name == EXTRA_LAN && -z $EXTRA_LAN ]] && continue
    valid_ipv4_cidr "${!name}" || fail "Укажи IPv4-адрес с префиксом CIDR в $name"
done

interface_pattern='^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$'
[[ $WG_INTERFACE =~ $interface_pattern ]] || fail "Неверное имя интерфейса в WG_INTERFACE"
[[ $WAN_INTERFACE =~ $interface_pattern ]] || fail "Укажи имя интерфейса или auto в WAN_INTERFACE"
[[ $EUID -eq 0 ]] || fail "Запусти скрипт через sudo"

CONFIG="/etc/wireguard/${WG_INTERFACE}.conf"

[[ ! -e $CONFIG && ! -L $CONFIG ]] || fail "Конфигурация $CONFIG уже существует"

# ==============================================
# 1. УСТАНОВКА
# ==============================================

echo "[1/6] Установка WireGuard..."

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
    wireguard wireguard-tools iptables

# ==============================================
# 2. ОПРЕДЕЛЕНИЕ СЕТЕВОГО ИНТЕРФЕЙСА
# ==============================================

if [[ "$WAN_INTERFACE" == "auto" ]]; then
    WAN_INTERFACE=$(
        ip -4 route show default |
        awk '/default/ {print $5; exit}'
    )
fi

[[ $WAN_INTERFACE =~ $interface_pattern ]] || fail "Не удалось определить внешний интерфейс"

echo "Внешний интерфейс: $WAN_INTERFACE"

# ==============================================
# 3. ГЕНЕРАЦИЯ КЛЮЧЕЙ
# ==============================================

echo "[2/6] Генерация ключей..."

install -d -m 700 /etc/wireguard
umask 077

PRIVATE_KEY=$(wg genkey)
PUBLIC_KEY=$(printf '%s' "$PRIVATE_KEY" | wg pubkey)
PRESHARED_KEY=$(wg genpsk)

printf '%s\n' "$PUBLIC_KEY" > \
    /etc/wireguard/server-public.key

# ==============================================
# 4. IP FORWARDING
# ==============================================

echo "[3/6] Включение маршрутизации..."

cat > /etc/sysctl.d/99-wireguard-forward.conf <<EOF
net.ipv4.ip_forward=1
EOF

sysctl -w net.ipv4.ip_forward=1

# ==============================================
# 5. СОЗДАНИЕ КОНФИГУРАЦИИ
# ==============================================

echo "[4/6] Создание WireGuard-конфигурации..."

cat > "$CONFIG" <<EOF
[Interface]
Address = $VPS_WG_ADDRESS
PrivateKey = $PRIVATE_KEY

PostUp = iptables -A FORWARD -i %i -o $WAN_INTERFACE -j ACCEPT
PostUp = iptables -A FORWARD -i $WAN_INTERFACE -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
PostUp = iptables -t nat -A POSTROUTING -s $HOME_LAN -o $WAN_INTERFACE -j MASQUERADE
${EXTRA_LAN:+PostUp = iptables -t nat -A POSTROUTING -s $EXTRA_LAN -o $WAN_INTERFACE -j MASQUERADE}
PostUp = iptables -t nat -A POSTROUTING -s $VPS_WG_ADDRESS -o $WAN_INTERFACE -j MASQUERADE

PostDown = iptables -D FORWARD -i %i -o $WAN_INTERFACE -j ACCEPT
PostDown = iptables -D FORWARD -i $WAN_INTERFACE -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s $HOME_LAN -o $WAN_INTERFACE -j MASQUERADE
${EXTRA_LAN:+PostDown = iptables -t nat -D POSTROUTING -s $EXTRA_LAN -o $WAN_INTERFACE -j MASQUERADE}
PostDown = iptables -t nat -D POSTROUTING -s $VPS_WG_ADDRESS -o $WAN_INTERFACE -j MASQUERADE

[Peer]
PublicKey = $KEENETIC_PUBLIC_KEY
PresharedKey = $PRESHARED_KEY
Endpoint = $KEENETIC_ENDPOINT:$KEENETIC_PORT
AllowedIPs = $KEENETIC_WG_ADDRESS, $HOME_LAN${EXTRA_LAN:+, $EXTRA_LAN}
PersistentKeepalive = 15
EOF

chmod 600 "$CONFIG"

# ==============================================
# 6. ЗАПУСК
# ==============================================

echo "[5/6] Запуск WireGuard..."

systemctl enable "wg-quick@${WG_INTERFACE}"
systemctl start "wg-quick@${WG_INTERFACE}"

# ==============================================
# РЕЗУЛЬТАТ
# ==============================================

echo
echo "[6/6] Настройка завершена!"
echo
echo "=========================================="
echo "ПАРАМЕТРЫ ДЛЯ KEENETIC"
echo "=========================================="
echo "Публичный ключ VPS:"
echo "$PUBLIC_KEY"
echo
echo "Общий ключ (PSK):"
echo "$PRESHARED_KEY"
echo
echo "IP Keenetic: $KEENETIC_WG_ADDRESS"
echo "IP VPS:     $VPS_WG_ADDRESS"
echo "Endpoint:   $KEENETIC_ENDPOINT:$KEENETIC_PORT"
echo "=========================================="
echo
echo "Вставь PublicKey VPS и PSK в Keenetic."
echo "Затем включи новое WireGuard-подключение."
echo
echo "Проверка: sudo wg show"
