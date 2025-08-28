import requests
import socket
import ssl
from datetime import datetime
import shodan
import whois
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet

# 🔑 Coloque sua chave da API do Shodan
SHODAN_API_KEY = "IwLPVOzAWeIKFrN2SIF19eCDYgyzeXPu"

# Lista de cabeçalhos de segurança recomendados
security_headers = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "X-XSS-Protection",
    "Referrer-Policy"
]

# Lista de plugins WordPress mais críticos
plugins_wp_comuns = [
    "wp-content/plugins/revslider/",
    "wp-content/plugins/wp-file-manager/",
    "wp-content/plugins/contact-form-7/",
    "wp-content/plugins/woocommerce/"
]

def check_ssl_expiry(hostname):
    """Verifica quando o SSL expira"""
    context = ssl.create_default_context()
    conn = context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=hostname)
    conn.settimeout(5.0)
    conn.connect((hostname, 443))
    ssl_info = conn.getpeercert()
    expiry_date = datetime.strptime(ssl_info['notAfter'], "%b %d %H:%M:%S %Y %Z")
    days_left = (expiry_date - datetime.utcnow()).days
    conn.close()
    return expiry_date, days_left

def check_security_headers(response):
    """Checa cabeçalhos de segurança"""
    found, missing = [], []
    for header in security_headers:
        if header in response.headers:
            found.append(f"{header}: {response.headers[header]}")
        else:
            missing.append(header)
    return found, missing

def check_shodan_info(hostname):
    """Consulta Shodan para vulnerabilidades conhecidas"""
    api = shodan.Shodan(SHODAN_API_KEY)
    ip = socket.gethostbyname(hostname)
    host_info = api.host(ip)

    portas_abertas = host_info.get('ports', [])
    vulnerabilidades = list(host_info.get('vulns', {}).keys()) if 'vulns' in host_info else []
    ultima_analise = host_info.get('last_update', 'last_date')

    return ip, ultima_analise, portas_abertas, vulnerabilidades

def check_wordpress(url):
    """Verifica se é WordPress e plugins comuns"""
    vulnerabilidades = []
    try:
        r = requests.get(url, timeout=5)
        if "wp-content" in r.text or "wp-includes" in r.text:
            vulnerabilidades.append("WordPress detectado.")
            for plugin in plugins_wp_comuns:
                test_url = url.rstrip("/") + "/" + plugin
                resp = requests.get(test_url, timeout=5)
                if resp.status_code == 200:
                    vulnerabilidades.append(f"Possível plugin vulnerável encontrado: {plugin}")
    except Exception as e:
        vulnerabilidades.append(f"Erro ao verificar WordPress: {e}")
    return vulnerabilidades

def check_domain_info(hostname):
    """Consulta WHOIS do domínio"""
    try:
        info = whois.whois(hostname)
        return {
            "registrar": info.registrar,
            "data_criacao": info.creation_date,
            "data_expiracao": info.expiration_date,
            "dns": info.name_servers
        }
    except Exception as e:
        return {"erro": str(e)}

def check_subdomains(hostname):
    """Busca subdomínios usando crt.sh"""
    try:
        url = f"https://crt.sh/?q=%25.{hostname}&output=json"
        r = requests.get(url, timeout=10)
        if r.status_code == 200:
            results = r.json()
            subdomains = list(set([item["name_value"] for item in results]))
            return subdomains[:10]  # limitar a 10
    except Exception:
        return []
    return []

def gerar_relatorio_pdf(dados, nome_arquivo="relatorio_segurança.pdf"):
    """Gera um PDF com os resultados"""
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(nome_arquivo)
    elementos = []

    elementos.append(Paragraph("Relatório de Segurança do Site", styles['Title']))
    elementos.append(Spacer(1, 12))

    elementos.append(Paragraph(f" Data da análise: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}", styles['Normal']))
    elementos.append(Paragraph(f" Site: {dados['site']}", styles['Normal']))
    elementos.append(Paragraph(f" IP: {dados['ip']}", styles['Normal']))
    elementos.append(Paragraph(f" Status HTTP: {dados['status_http']}", styles['Normal']))
    elementos.append(Spacer(1, 12))

    elementos.append(Paragraph(" Certificado SSL", styles['Heading2']))
    elementos.append(Paragraph(f"Expira em: {dados['ssl_expira']} ({dados['ssl_dias']} dias restantes)", styles['Normal']))
    elementos.append(Spacer(1, 12))

    elementos.append(Paragraph(" Cabeçalhos de Segurança Encontrados", styles['Heading2']))
    for h in dados['headers_encontrados']:
        elementos.append(Paragraph(f" {h}", styles['Normal']))
    if not dados['headers_encontrados']:
        elementos.append(Paragraph(" Nenhum cabeçalho encontrado.", styles['Normal']))
    elementos.append(Spacer(1, 12))

    elementos.append(Paragraph(" Cabeçalhos Ausentes", styles['Heading2']))
    for h in dados['headers_ausentes']:
        elementos.append(Paragraph(f" {h}", styles['Normal']))
    if not dados['headers_ausentes']:
        elementos.append(Paragraph(" Todos presentes.", styles['Normal']))
    elementos.append(Spacer(1, 12))

    elementos.append(Paragraph(" Informações do Shodan", styles['Heading2']))
    elementos.append(Paragraph(f" Última análise: {dados['shodan_data']}", styles['Normal']))
    elementos.append(Paragraph(f" Portas abertas: {', '.join(map(str, dados['shodan_portas'])) if dados['shodan_portas'] else 'Nenhuma'}", styles['Normal']))
    if dados['shodan_vulns']:
        elementos.append(Paragraph(" Vulnerabilidades:", styles['Normal']))
        for v in dados['shodan_vulns']:
            elementos.append(Paragraph(f"- {v}", styles['Normal']))
    else:
        elementos.append(Paragraph(" Nenhuma vulnerabilidade encontrada.", styles['Normal']))
    elementos.append(Spacer(1, 12))

    elementos.append(Paragraph(" Verificação WordPress e Plugins", styles['Heading2']))
    for v in dados['wordpress']:
        elementos.append(Paragraph(f" {v}", styles['Normal']))
    if not dados['wordpress']:
        elementos.append(Paragraph(" Nenhum sinal de WordPress ou plugins vulneráveis detectados.", styles['Normal']))
    elementos.append(Spacer(1, 12))

    elementos.append(Paragraph(" Informações do Domínio (WHOIS)", styles['Heading2']))
    if "erro" in dados['whois']:
        elementos.append(Paragraph(f" Erro: {dados['whois']['erro']}", styles['Normal']))
    else:
        elementos.append(Paragraph(f"Registrar: {dados['whois'].get('registrar', 'Desconhecido')}", styles['Normal']))
        elementos.append(Paragraph(f"Criado em: {dados['whois'].get('data_criacao', 'Desconhecido')}", styles['Normal']))
        elementos.append(Paragraph(f"Expira em: {dados['whois'].get('data_expiracao', 'Desconhecido')}", styles['Normal']))
        elementos.append(Paragraph(f"Servidores DNS: {dados['whois'].get('dns', 'Desconhecido')}", styles['Normal']))
    elementos.append(Spacer(1, 12))

    elementos.append(Paragraph(" Subdomínios / Instâncias", styles['Heading2']))
    if dados['subdominios']:
        for s in dados['subdominios']:
            elementos.append(Paragraph(f"- {s}", styles['Normal']))
    else:
        elementos.append(Paragraph("Nenhum subdomínio encontrado.", styles['Normal']))

    doc.build(elementos)
    print(f"\n📄 Relatório gerado: {nome_arquivo}")

def check_site(url):
    print(f"\n🔍 Verificando {url}...\n")
    dados = {"site": url}

    try:
        response = requests.get(url, timeout=5)
        dados["status_http"] = response.status_code
        print(f"✅ Status HTTP: {response.status_code}")
    except Exception as e:
        print(f"❌ Erro ao acessar o site: {e}")
        return

    hostname = url.replace("https://", "").replace("http://", "").split("/")[0]

    try:
        expiry_date, days_left = check_ssl_expiry(hostname)
        dados["ssl_expira"] = expiry_date
        dados["ssl_dias"] = days_left
    except Exception:
        dados["ssl_expira"] = "Desconhecido"
        dados["ssl_dias"] = "Desconhecido"

    encontrados, ausentes = check_security_headers(response)
    dados["headers_encontrados"] = encontrados
    dados["headers_ausentes"] = ausentes

    try:
        ip, data_shodan, portas, vulns = check_shodan_info(hostname)
        dados["ip"] = ip
        dados["shodan_data"] = data_shodan
        dados["shodan_portas"] = portas
        dados["shodan_vulns"] = vulns
    except Exception:
        dados["ip"] = "Desconhecido"
        dados["shodan_data"] = "Desconhecido"
        dados["shodan_portas"] = []
        dados["shodan_vulns"] = []

    dados["wordpress"] = check_wordpress(url)
    dados["whois"] = check_domain_info(hostname)
    dados["subdominios"] = check_subdomains(hostname)

    gerar_relatorio_pdf(dados)

if __name__ == "__main__":
    site = input("Digite o URL do site (ex: https://exemplo.com): ")
    check_site(site)
