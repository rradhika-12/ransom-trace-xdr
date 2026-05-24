import requests


# =====================================================
# ABUSEIPDB LOOKUP
# =====================================================

def check_ip_reputation(

    ip: str,

    api_key: str

):

    if not ip:
        return None

    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {

        "Key": api_key,

        "Accept": "application/json"

    }

    params = {

        "ipAddress": ip,

        "maxAgeInDays": 90

    }

    try:

        response = requests.get(

            url,

            headers=headers,

            params=params,

            timeout=10

        )

        data = response.json()

        return data.get("data")

    except Exception as e:

        print(
            f"[AbuseIPDB Error] {e}"
        )

        return None
