import ipaddress
import re
import urllib.request
from bs4 import BeautifulSoup
import socket
import requests
from urllib.parse import urlparse
import tldextract
import whois
from datetime import datetime
import time

class FeatureExtractor:
    def __init__(self, url):
        self.url = url
        self.domain = ""
        self.soup = None
        self.response = None
        
        try:
            # Add scheme if missing
            if not re.match(r"^https?://", self.url):
                self.url = "http://" + self.url
            
            self.parsed_url = urlparse(self.url)
            self.domain = self.parsed_url.netloc
            self.extracted_domain = tldextract.extract(self.url)
            
            # Try to fetch HTML content for HTML-based features (timeout 3 seconds)
            try:
                self.response = requests.get(self.url, timeout=3)
                self.soup = BeautifulSoup(self.response.text, 'html.parser')
            except:
                pass
                
        except Exception as e:
            print(f"Error parsing URL: {e}")

    # 1. having_IP_Address: If IP is used as an alternative of the domain name
    def having_IP_Address(self):
        try:
            ipaddress.ip_address(self.domain)
            return -1 # Phishing
        except:
            return 1 # Legitimate

    # 2. URL_Length: Phishers use long URLs to hide the doubtful part.
    def URL_Length(self):
        if len(self.url) < 54:
            return 1
        elif 54 <= len(self.url) <= 75:
            return 0
        else:
            return -1

    # 3. Shortining_Service: Links like bit.ly
    def Shortining_Service(self):
        match = re.search('bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|'
                          'yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|'
                          'short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|'
                          'doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|'
                          'db\.tt|qr\.ae|adf\.ly|goo\.gl|bitly\.com|cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|'
                          'q\.gs|is\.gd|po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|'
                          'x\.co|prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|'
                          'tr\.im|link\.zip\.net',
                          self.url)
        if match:
            return -1
        else:
            return 1

    # 4. having_At_Symbol: Browser ignores anything before @
    def having_At_Symbol(self):
        if "@" in self.url:
            return -1
        return 1

    # 5. double_slash_redirecting: Position of // 
    def double_slash_redirecting(self):
        list = [x.start(0) for x in re.finditer('//', self.url)]
        if list[len(list)-1] > 6:
            return -1
        return 1

    # 6. Prefix_Suffix: Dashboard separated by -
    def Prefix_Suffix(self):
        if '-' in self.domain:
            return -1
        return 1

    # 7. having_Sub_Domain
    def having_Sub_Domain(self):
        subdomains = self.extracted_domain.subdomain.split('.')
        if len(subdomains) == 0 or subdomains[0] == '':
            return 1
        elif len(subdomains) == 1:
            return 0
        return -1

    # 8. SSLfinal_State: Heuristic approximation (proper implementation requires verifying cert age and issuer)
    def SSLfinal_State(self):
        if self.parsed_url.scheme == 'https':
            return 1
        return -1

    # 9. Domain_registeration_length: 
    def Domain_registeration_length(self):
        try:
            domain_info = whois.whois(self.domain)
            expiration_date = domain_info.expiration_date
            if isinstance(expiration_date, list):
                expiration_date = expiration_date[0]
            if expiration_date:
                today = datetime.now()
                registration_length = abs((expiration_date - today).days)
                if registration_length / 365 <= 1:
                    return -1 # Phishing
                return 1
            return -1
        except:
            return -1

    # 10. Favicon: Checking if favicon is loaded from external domain
    def Favicon(self):
        if self.soup:
            for head in self.soup.find_all('link'):
                if head.get('href') and ('favicon' in head.get('href').lower() or 'icon' in head.get('rel', [])):
                    favicon_url = head.get('href')
                    if self.domain not in favicon_url and 'http' in favicon_url:
                        return -1
            return 1
        return -1 # Default assumption (suspicious if no content)

    # 11. port: Check if non-standard ports are open (Skipped due to slowness, defaulting to 1)
    def port(self):
        return 1

    # 12. HTTPS_token
    def HTTPS_token(self):
        if 'https' in self.domain:
            return -1
        return 1

    # 13. Request_URL: Object loaded from same domain
    def Request_URL(self):
        if not self.soup:
            return 1 # Default
        
        i, success = 0, 0
        for img in self.soup.find_all('img', src=True):
            dots = [x.start(0) for x in re.finditer('\.', img['src'])]
            if self.url in img['src'] or self.domain in img['src'] or len(dots) == 1:
                success += 1
            i += 1
            
        for audio in self.soup.find_all('audio', src=True):
            dots = [x.start(0) for x in re.finditer('\.', audio['src'])]
            if self.url in audio['src'] or self.domain in audio['src'] or len(dots) == 1:
                success += 1
            i += 1
            
        for embed in self.soup.find_all('embed', src=True):
            dots = [x.start(0) for x in re.finditer('\.', embed['src'])]
            if self.url in embed['src'] or self.domain in embed['src'] or len(dots) == 1:
                success += 1
            i += 1
            
        for i_frame in self.soup.find_all('iframe', src=True):
            dots = [x.start(0) for x in re.finditer('\.', i_frame['src'])]
            if self.url in i_frame['src'] or self.domain in i_frame['src'] or len(dots) == 1:
                success += 1
            i += 1
            
        try:
            percentage = success / float(i) * 100
            if percentage < 22.0:
                return 1
            elif 22.0 <= percentage < 61.0:
                return 0
            else:
                return -1
        except:
            return 1

    # 14. URL_of_Anchor
    def URL_of_Anchor(self):
        if not self.soup:
            return -1
            
        percentage, i, unsafe = 0, 0, 0
        for a in self.soup.find_all('a', href=True):
            if "#" in a['href'] or "javascript" in a['href'].lower() or "mailto" in a['href'].lower() or not (self.url in a['href'] or self.domain in a['href']):
                unsafe += 1
            i += 1
            
        try:
            if i == 0:
                return 0
            percentage = unsafe / float(i) * 100
            if percentage < 31.0:
                return 1
            elif 31.0 <= percentage < 67.0:
                return 0
            else:
                return -1
        except:
            return -1

    # 15. Links_in_tags
    def Links_in_tags(self):
        if not self.soup: return 1
        
        i, success = 0, 0
        for link in self.soup.find_all('link', href=True):
            dots = [x.start(0) for x in re.finditer('\.', link['href'])]
            if self.url in link['href'] or self.domain in link['href'] or len(dots) == 1:
                success += 1
            i += 1

        for script in self.soup.find_all('script', src=True):
            dots = [x.start(0) for x in re.finditer('\.', script['src'])]
            if self.url in script['src'] or self.domain in script['src'] or len(dots) == 1:
                success += 1
            i += 1
            
        try:
            percentage = success / float(i) * 100
            if percentage < 17.0:
                return 1
            elif 17.0 <= percentage < 81.0:
                return 0
            else:
                return -1
        except:
            return 1

    # 16. SFH (Server Form Handler)
    def SFH(self):
        if not self.soup: return 1
        for form in self.soup.find_all('form', action=True):
            if form['action'] == "" or form['action'] == "about:blank":
                return -1
            elif self.url not in form['action'] and self.domain not in form['action']:
                return 0
        return 1

    # 17. Submitting_to_email
    def Submitting_to_email(self):
        if self.response:
            if re.search(r"mail\(\)|mailto:?", self.response.text):
                return -1
        return 1

    # 18. Abnormal_URL
    def Abnormal_URL(self):
        try:
            domain_info = whois.whois(self.domain)
            hostname = domain_info.domain_name
            if isinstance(hostname, list):
                if any(self.extracted_domain.domain.upper() in h.upper() for h in hostname if h):
                    return 1
            else:
                if hostname and self.extracted_domain.domain.upper() in hostname.upper():
                    return 1
            return -1
        except:
            return -1

    # 19. Redirect
    def Redirect(self):
        if self.response:
            if len(self.response.history) <= 1:
                return 0
            elif len(self.response.history) >= 2:
                return 1
        return 0

    # 20. on_mouseover
    def on_mouseover(self):
        if self.response:
            if re.search("<script>.+onmouseover.+</script>", self.response.text):
                return -1
        return 1

    # 21. RightClick
    def RightClick(self):
        if self.response:
            if re.search(r"event.button ?== ?2", self.response.text):
                return -1
        return 1

    # 22. popUpWidnow
    def popUpWidnow(self):
        if self.response:
            if re.search(r"alert\(", self.response.text):
                return -1
        return 1

    # 23. Iframe
    def Iframe(self):
        if self.response:
            if re.search(r"<iframe>|<frameBorder>", self.response.text):
                return -1
        return 1

    # 24. age_of_domain
    def age_of_domain(self):
        try:
            domain_info = whois.whois(self.domain)
            creation_date = domain_info.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            if creation_date:
                today = datetime.now()
                age = abs((today - creation_date).days)
                if age / 30 < 6:
                    return -1
                return 1
            return -1
        except:
            return -1

    # 25. DNSRecord
    def DNSRecord(self):
        try:
            domain_info = whois.whois(self.domain)
            return 1 if domain_info.domain_name else -1
        except:
            return -1

    # 26. web_traffic (default approximation)
    def web_traffic(self):
        return -1 

    # 27. Page_Rank (default approximation)
    def Page_Rank(self):
        return -1

    # 28. Google_Index (heuristic)
    def Google_Index(self):
        return -1

    # 29. Links_pointing_to_page
    def Links_pointing_to_page(self):
        return 0

    # 30. Statistical_report
    def Statistical_report(self):
        return 1
        
    def generate_features(self):
        features = [
            self.having_IP_Address(),
            self.URL_Length(),
            self.Shortining_Service(),
            self.having_At_Symbol(),
            self.double_slash_redirecting(),
            self.Prefix_Suffix(),
            self.having_Sub_Domain(),
            self.SSLfinal_State(),
            self.Domain_registeration_length(),
            self.Favicon(),
            self.port(),
            self.HTTPS_token(),
            self.Request_URL(),
            self.URL_of_Anchor(),
            self.Links_in_tags(),
            self.SFH(),
            self.Submitting_to_email(),
            self.Abnormal_URL(),
            self.Redirect(),
            self.on_mouseover(),
            self.RightClick(),
            self.popUpWidnow(),
            self.Iframe(),
            self.age_of_domain(),
            self.DNSRecord(),
            self.web_traffic(),
            self.Page_Rank(),
            self.Google_Index(),
            self.Links_pointing_to_page(),
            self.Statistical_report()
        ]
        return features
