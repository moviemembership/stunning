"""Resolve temporary household links without launching a browser."""
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit, urljoin
import requests

NO_CODE = "No code received. Please make sure you have already sent the email."
EXPIRED = (
    "this link is no longer valid", "link is no longer valid",
    "please request again on the original device", "link has expired",
    "code has expired", "此链接已失效", "链接已失效", "请在原设备上重新请求",
    "已过期", "este enlace ya no es válido", "este enlace ya no es valido",
)
class PageText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts, self.links, self.hidden = [], [], 0
    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.hidden += 1
        if tag == "a":
            self.links.extend(v for k,v in attrs if k == "href" and v)
    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.hidden = max(0, self.hidden - 1)
    def handle_data(self, text):
        if not self.hidden and text.strip():
            self.parts.append(text.strip())

class HouseholdCodeElement(HTMLParser):
    """Read the same OTP element used by the existing customer helper."""
    def __init__(self):
        super().__init__()
        self.depth = 0
        self.parts = []
        self.codes = []
    def handle_starttag(self, tag, attrs):
        if self.depth:
            if tag not in ("br", "img", "input", "hr", "meta", "link", "wbr"):
                self.depth += 1
        elif dict(attrs).get("data-uia") == "travel-verification-otp":
            self.depth = 1
            self.parts = []
    def handle_endtag(self, tag):
        if self.depth and tag not in ("br", "img", "input", "hr", "meta", "link", "wbr"):
            self.depth -= 1
            if self.depth == 0:
                self.codes.append("".join(self.parts).strip())
    def handle_data(self, text):
        if self.depth:
            self.parts.append(text)

def allowed_url(url):
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    return (p.scheme == "https" and not p.username and not p.password and
            p.port in (None,443) and
            (host == "netflix.com" or host.endswith(".netflix.com") or
             host == "yzm.4knaifei.cn"))

def read_code(html):
    page = PageText()
    page.feed(html)
    text = " ".join(page.parts)
    if any(phrase in text.lower() for phrase in EXPIRED):
        return None, NO_CODE
    otp = HouseholdCodeElement()
    otp.feed(html)
    if otp.codes:
        values = {"".join(v.split()) for v in otp.codes}
        if len(values) == 1 and re.fullmatch(r"[0-9]{4}", next(iter(values))):
            return values.pop(), None
        return None, "The household code element did not contain one valid four-digit code."
    labeled = set(re.findall(r"(?:code|验证码|驗證碼)\s*(?:is\s*)?[:：-]?\s*([0-9]{4})(?![0-9])", text, re.I))
    numbers = labeled or {p for p in page.parts if re.fullmatch(r"[0-9]{4}",p)}
    if len(numbers) == 1:
        return numbers.pop(), None
    return None, "The household page did not provide a readable code. It may require JavaScript."

def resolve_link(value):
    if not isinstance(value,str):
        return None, "The provider returned an unsupported household link."
    if any(p in value.lower() for p in EXPIRED):
        return None, NO_CODE
    page = PageText()
    page.feed(value)
    links = page.links or re.findall(r"https://[^\s<>\"']+",value)
    links = list(dict.fromkeys(links))
    if len(links) != 1:
        return None, "The provider did not return one identifiable household link."
    url = links[0]
    try:
        with requests.Session() as session:
            for _ in range(4):
                if not allowed_url(url):
                    return None, "Household link domain is unsupported. Check the provider link format."
                with session.get(url,headers={"User-Agent": "Mozilla/5.0"},timeout=(4,10),allow_redirects=False,stream=True) as response:
                    if response.status_code in (301,302,303,307,308):
                        target = response.headers.get("Location")
                        if not target:
                            break
                        url = urljoin(url,target)
                        continue
                    if response.status_code in (404,410):
                        return None, NO_CODE
                    if response.status_code != 200:
                        return None, "Household page is temporarily unavailable. Please try again."
                    content=bytearray()
                    for chunk in response.iter_content(65536):
                        content.extend(chunk)
                        if len(content)>2*1024*1024:
                            return None, "Household page response is too large."
                    return read_code(content.decode(response.encoding or "utf-8",errors="replace"))
    except (requests.RequestException,ValueError):
        return None, "Could not load the household page. Please try again."
    return None, "The household link redirected too many times."
