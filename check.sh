#!/usr/bin/env bash
#
# header_tls_audit.sh — Auditoría de TLS y cabeceras HTTP/HTTPS para evidencias de pentest
#
# Uso:
#   ./header_tls_audit.sh dominios.txt
#   cat dominios.txt | ./header_tls_audit.sh
#
# El archivo de dominios debe tener un host por linea. Lineas vacias o que
# empiezan con # se ignoran. Se aceptan entradas con o sin esquema/ruta
# (https://test.kupos.cl/algo -> test.kupos.cl).
#
# Solo se imprimen los hosts/puertos que presentan al menos una misconfig.
# Tambien se vuelca una copia sin colores a un archivo de resultados.

set -u

# ----------------------------- Configuracion --------------------------------
PORTS=(3000 80 443 8080 3001 8443)   # puertos a probar
CONNECT_TIMEOUT=3                     # timeout de chequeo de puerto abierto (s)
TLS_TIMEOUT=10                        # timeout por handshake openssl (s)
HTTP_TIMEOUT=15                       # timeout por request curl (s)
UA="Mozilla/5.0 (X11; Linux x86_64) header_tls_audit"
OUT_FILE="audit_results_$(date +%Y%m%d_%H%M%S).txt"

# Cabeceras de seguridad consideradas obligatorias en respuestas HTTPS
# (X-XSS-Protection se omite a proposito: esta deprecada).

# ----------------------------- Colores --------------------------------------
if [ -t 1 ]; then
  C_HOST=$'\033[1;36m'; C_FIND=$'\033[0;33m'; C_RST=$'\033[0m'; C_DIM=$'\033[2m'
else
  C_HOST=""; C_FIND=""; C_RST=""; C_DIM=""
fi

# ----------------------------- Dependencias ---------------------------------
for bin in curl openssl timeout sed grep awk; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "ERROR: falta la dependencia '$bin'." >&2
    exit 1
  fi
done

# ----------------------------- Helpers --------------------------------------
# Imprime a stdout (con color) y al archivo de salida (sin color).
log()      { printf '%s\n' "$1"; printf '%s\n' "$2" >>"$OUT_FILE"; }
log_host() { log "${C_HOST}[+] $1${C_RST}" "[+] $1"; }
log_find() { log "      ${C_FIND}- $1${C_RST}" "      - $1"; }

openssl_supports() { openssl s_client -help 2>&1 | grep -q -- "-$1"; }

port_open() {
  # $1 host  $2 port
  timeout "$CONNECT_TIMEOUT" bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null
}

tls_handshake() {
  # $1 host  $2 port  $3 proto(flag openssl, ej tls1_1)
  printf 'Q\n' | timeout "$TLS_TIMEOUT" \
    openssl s_client -connect "$1:$2" -servername "$1" "-$3" 2>/dev/null \
    | grep -q "BEGIN CERTIFICATE"
}

# Extrae el valor de una cabecera (case-insensitive, primera aparicion).
get_header() {
  printf '%s\n' "$HEADERS" | grep -i "^$1:" | head -n1 \
    | sed -E 's/^[^:]+:[[:space:]]*//' | tr -d '\r'
}

# ----------------------------- Auditoria por host/puerto --------------------
audit_endpoint() {
  local host="$1" port="$2"
  local findings=() is_tls=0 scheme url

  port_open "$host" "$port" || return 0   # puerto cerrado -> silencio

  # --- Deteccion de TLS y versiones obsoletas ---
  local proto label
  for proto in ssl3 tls1 tls1_1 tls1_2 tls1_3; do
    openssl_supports "$proto" || continue
    if tls_handshake "$host" "$port" "$proto"; then
      is_tls=1
      case "$proto" in
        ssl3)   findings+=("SSLv3 habilitado (protocolo obsoleto e inseguro)") ;;
        tls1)   findings+=("TLS 1.0 habilitada (protocolo obsoleto)") ;;
        tls1_1) findings+=("TLS 1.1 habilitada (protocolo obsoleto)") ;;
      esac
    fi
  done

  if [ "$is_tls" -eq 1 ]; then scheme="https"; else scheme="http"; fi
  url="$scheme://$host:$port/"

  # --- Captura de cabeceras (primera respuesta, sin seguir redirecciones) ---
  HEADERS="$(curl -sS -k -m "$HTTP_TIMEOUT" -A "$UA" -D - -o /dev/null "$url" 2>/dev/null)"
  if [ -z "$HEADERS" ]; then
    # Sin respuesta HTTP. Si igual habia TLS obsoleto, reportarlo.
    if [ "${#findings[@]}" -gt 0 ]; then
      log_host "$host:$port  ${C_DIM}($scheme — sin respuesta HTTP)${C_RST}"
      for f in "${findings[@]}"; do log_find "$f"; done
    fi
    return 0
  fi

  local status; status="$(printf '%s\n' "$HEADERS" | head -n1 | tr -d '\r')"

  # --- Texto plano sin redireccion a HTTPS ---
  if [ "$is_tls" -eq 0 ]; then
    local loc; loc="$(get_header location)"
    if printf '%s' "$status" | grep -qE ' 30[0-9]'; then
      printf '%s' "$loc" | grep -qiE '^https://' \
        || findings+=("Redireccion HTTP que NO apunta a HTTPS: ${loc:-<sin Location>}")
    else
      findings+=("Servicio servido en texto plano (HTTP) sin redireccion a HTTPS")
    fi
  fi

  # --- Strict-Transport-Security (solo relevante en HTTPS) ---
  if [ "$is_tls" -eq 1 ] && [ -z "$(get_header strict-transport-security)" ]; then
    findings+=("Falta Strict-Transport-Security (HSTS)")
  fi

  # --- Content-Security-Policy ---
  local csp; csp="$(get_header content-security-policy)"
  if [ -z "$csp" ]; then
    findings+=("Falta Content-Security-Policy (CSP)")
  else
    local csp_l; csp_l="$(printf '%s' "$csp" | tr '[:upper:]' '[:lower:]')"
    printf '%s' "$csp_l" | grep -q "unsafe-inline" \
      && findings+=("CSP contiene 'unsafe-inline'")
    printf '%s' "$csp_l" | grep -q "unsafe-eval" \
      && findings+=("CSP contiene 'unsafe-eval'")
    printf '%s' "$csp_l" | grep -qE "(default-src|script-src)[^;]*\*" \
      && findings+=("CSP con origen comodin '*' en default-src/script-src")
    printf '%s' "$csp_l" | grep -q "default-src" \
      || printf '%s' "$csp_l" | grep -q "script-src" \
      || findings+=("CSP sin 'default-src' ni 'script-src' (politica base ausente)")
  fi

  # --- X-Content-Type-Options ---
  local xcto; xcto="$(get_header x-content-type-options | tr '[:upper:]' '[:lower:]')"
  if [ -z "$xcto" ]; then
    findings+=("Falta X-Content-Type-Options: nosniff")
  elif ! printf '%s' "$xcto" | grep -q "nosniff"; then
    findings+=("X-Content-Type-Options con valor incorrecto: $xcto")
  fi

  # --- Clickjacking: X-Frame-Options o CSP frame-ancestors ---
  if [ -z "$(get_header x-frame-options)" ] \
     && ! printf '%s' "${csp:-}" | grep -qi "frame-ancestors"; then
    findings+=("Falta X-Frame-Options / CSP frame-ancestors (riesgo de clickjacking)")
  fi

  # --- Referrer-Policy / Permissions-Policy ---
  [ -z "$(get_header referrer-policy)" ]    && findings+=("Falta Referrer-Policy")
  [ -z "$(get_header permissions-policy)" ] && findings+=("Falta Permissions-Policy")

  # --- Cabecera Server distinta de Cloudflare ---
  local server; server="$(get_header server)"
  if [ -n "$server" ]; then
    if ! printf '%s' "$server" | grep -qi "cloudflare"; then
      findings+=("Server distinto de Cloudflare: '$server' (posible exposicion del origen)")
    fi
    printf '%s' "$server" | grep -qE '[0-9]+\.[0-9]+' \
      && findings+=("Server expone version: '$server'")
  fi

  # --- Divulgacion de tecnologia ---
  local xpb; xpb="$(get_header x-powered-by)"
  [ -n "$xpb" ] && findings+=("X-Powered-By expone tecnologia: '$xpb'")
  local xav; xav="$(get_header x-aspnet-version)"
  [ -n "$xav" ] && findings+=("X-AspNet-Version expone version: '$xav'")
  local xamv; xamv="$(get_header x-aspnetmvc-version)"
  [ -n "$xamv" ] && findings+=("X-AspNetMvc-Version expone version: '$xamv'")

  # --- CORS permisivo ---
  local acao; acao="$(get_header access-control-allow-origin)"
  if [ "$acao" = "*" ]; then
    local acac; acac="$(get_header access-control-allow-credentials | tr '[:upper:]' '[:lower:]')"
    if [ "$acac" = "true" ]; then
      findings+=("CORS: Access-Control-Allow-Origin '*' junto a Allow-Credentials true (critico)")
    else
      findings+=("CORS permisivo: Access-Control-Allow-Origin '*'")
    fi
  fi

  # --- Atributos de cookies ---
  local cookies; cookies="$(printf '%s\n' "$HEADERS" | grep -i '^set-cookie:')"
  if [ -n "$cookies" ]; then
    if [ "$is_tls" -eq 1 ] && printf '%s' "$cookies" | grep -qivE 'secure'; then
      findings+=("Cookie(s) sin atributo Secure")
    fi
    printf '%s' "$cookies" | grep -qivE 'httponly' \
      && findings+=("Cookie(s) sin atributo HttpOnly")
    printf '%s' "$cookies" | grep -qivE 'samesite' \
      && findings+=("Cookie(s) sin atributo SameSite")
  fi

  # --- Metodo TRACE (Cross-Site Tracing) ---
  local trace_code
  trace_code="$(curl -sS -k -m "$HTTP_TIMEOUT" -A "$UA" -o /dev/null \
                 -w '%{http_code}' -X TRACE "$url" 2>/dev/null)"
  [ "$trace_code" = "200" ] && findings+=("Metodo HTTP TRACE habilitado (Cross-Site Tracing)")

  # --- Reporte: solo si hubo hallazgos ---
  if [ "${#findings[@]}" -gt 0 ]; then
    log_host "$host:$port  ${C_DIM}($scheme)${C_RST}"
    local f
    for f in "${findings[@]}"; do log_find "$f"; done
  fi
}

# ----------------------------- Lectura de entrada ---------------------------
read_input() {
  if [ "$#" -ge 1 ] && [ -f "$1" ]; then
    cat "$1"
  elif [ ! -t 0 ]; then
    cat
  else
    echo "Uso: $0 dominios.txt   (o pasar la lista por stdin)" >&2
    exit 1
  fi
}

# ----------------------------- Main -----------------------------------------
{
  echo "================================================================"
  echo " Auditoria de TLS y cabeceras HTTP — $(date '+%Y-%m-%d %H:%M:%S')"
  echo " Puertos: ${PORTS[*]}"
  echo "================================================================"
} | tee "$OUT_FILE"
echo

while IFS= read -r line; do
  line="$(printf '%s' "$line" | tr -d '\r' | sed -E 's/[[:space:]]//g')"
  [ -z "$line" ] && continue
  case "$line" in \#*) continue ;; esac
  # Normalizar: quitar esquema y ruta, dejar solo el host.
  host="$(printf '%s' "$line" \
            | sed -E 's#^[a-zA-Z]+://##; s#/.*$##; s#:[0-9]+$##')"
  [ -z "$host" ] && continue

  for port in "${PORTS[@]}"; do
    audit_endpoint "$host" "$port"
  done
done < <(read_input "$@")

echo
echo "Resultados guardados en: $OUT_FILE" | tee -a "$OUT_FILE"
