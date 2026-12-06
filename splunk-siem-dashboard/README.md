# Web Server Security Monitoring — Multi-Layer Splunk SIEM Dashboard

Multi-layer SOC monitoring dashboard built in **Splunk Enterprise (Dashboard Studio)** correlating web server logs (`access_combined`) with AWS VPC Flow network telemetry (`aws:cloudwatchlogs:vpcflow`) across a tabbed layout with a shared `Global Time Range` input.

---

## 1. Dashboard Overview

### Tab 1: Web Server (`access_combined`)
Monitors HTTP request volume, `4xx`/`5xx` error trends, client GeoIP distribution, top source IPs, and targeted application paths.

![Web Server Overview](images/web_server_overview.png)
![Web Server Top IPs & Targeted URIs](images/web_server_tables.png)

### Tab 2: AWS Network (`aws:cloudwatchlogs:vpcflow`)
Monitors accepted vs. rejected VPC flows, top blocked destination ports, and external horizontal reconnaissance across internal hosts.

![AWS Network Overview](images/aws_network_overview.png)
![AWS Network External Scanners](images/aws_network_scanners.png)

---

## 2. All Dashboard Panels & SPL Queries

### Tab 1 — Web Server (`sourcetype=access_combined`)

#### Total Requests (Single Value)
    index=* sourcetype=access_combined
    | stats count

#### Successful Requests (200) (Single Value)
    index=* sourcetype=access_combined status=200
    | stats count

#### Failed / Error Requests (4xx & 5xx) (Single Value)
    index=* sourcetype=access_combined status>=400
    | stats count

#### Error Requests Over Time (Column Chart)
    index=* sourcetype=access_combined status>=400
    | timechart count by status

#### Geographic Request Distribution (Choropleth Map)
    index=* sourcetype=access_combined
    | iplocation clientip
    | lookup geo_countries latitude AS lat longitude AS lon OUTPUT featureId AS country
    | stats count by country
    | geom geo_countries featureIdField=country

#### Top IPs by Successful Requests (Table)
    index=* sourcetype=access_combined status=200
    | stats count as "Successful Requests" by clientip
    | iplocation clientip
    | fillnull value="Internal / Unknown" Country
    | table clientip, Country, "Successful Requests"
    | sort - "Successful Requests"
    | rename clientip as "IP Address"

#### Top Targeted Pages (URIs) (Table)
    index=* sourcetype=access_combined
    | stats count as "Hits", count(eval(status>=400)) as "Errors" by uri_path, method
    | sort - Hits
    | head 15
    | rename uri_path as "Page / URI", method as "Method"

---

### Tab 2 — AWS Network (`sourcetype="aws:cloudwatchlogs:vpcflow"`)

#### Allowed Connections (ACCEPT) (Single Value)
    index=* sourcetype="aws:cloudwatchlogs:vpcflow"
    | rex "^\S+\s+\S+\s+\S+\s+(?<srcaddr>\S+)\s+(?<dstaddr>\S+)\s+(?<srcport>\S+)\s+(?<dstport>\S+)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(?<action>\S+)"
    | where action="ACCEPT"
    | stats count

#### Blocked Connections (REJECT) (Single Value)
    index=* sourcetype="aws:cloudwatchlogs:vpcflow"
    | rex "^\S+\s+\S+\s+\S+\s+(?<srcaddr>\S+)\s+(?<dstaddr>\S+)\s+(?<srcport>\S+)\s+(?<dstport>\S+)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(?<action>\S+)"
    | where action="REJECT"
    | stats count

#### Top Blocked Ports (REJECT) (Bar Chart)
    index=* sourcetype="aws:cloudwatchlogs:vpcflow"
    | rex "^\S+\s+\S+\s+\S+\s+(?<srcaddr>\S+)\s+(?<dstaddr>\S+)\s+(?<srcport>\S+)\s+(?<dstport>\S+)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(?<action>\S+)"
    | where action="REJECT"
    | stats count as "Blocked Attempts" by dstport
    | sort - "Blocked Attempts"
    | head 10
    | rename dstport as "Port"

#### External Scanners — Internal Hosts Targeted (Table)
    index=* sourcetype="aws:cloudwatchlogs:vpcflow"
    | rex "^\S+\s+\S+\s+\S+\s+(?<srcaddr>\S+)\s+(?<dstaddr>\S+)\s+(?<srcport>\S+)\s+(?<dstport>\S+)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(?<action>\S+)"
    | where NOT cidrmatch("10.0.0.0/8", srcaddr) AND NOT cidrmatch("172.16.0.0/12", srcaddr) AND NOT cidrmatch("192.168.0.0/16", srcaddr)
    | stats dc(dstaddr) as "Hosts Targeted", values(dstaddr) as "Internal IPs", dc(dstport) as "Ports Scanned", values(action) as "Action", count as "Total Attempts" by srcaddr
    | eval "Internal IPs"=mvjoin('Internal IPs', ", ")
    | rename srcaddr as "External IP"
    | sort - "Hosts Targeted", - "Total Attempts"

---

## 3. SOC Triage Playbook & MITRE ATT&CK Mapping

* **Horizontal Scanner Triage (`T1595.001` — Active Scanning: Scanning IP Blocks):** Filter **External Scanners — Internal Hosts Targeted** for high `Hosts Targeted` or `Ports Scanned`, confirm whether `Action` is strictly `REJECT` or includes `ACCEPT`, and check host/application logs on targeted internal IPs (`172.16.x.x`).
* **Service & Port Discovery (`T1046` — Network Service Discovery):** Review **Top Blocked Ports (REJECT)** for heavy probing on exposed or legacy ports (`23`, `445`, `11211`, `161`, `8080`).
* **Web Enumeration & Error Spikes (`T1595.002` — Active Scanning: Vulnerability Scanning):** Correlate **Error Requests Over Time** (`4xx`/`5xx`) and **Top Targeted Pages (URIs)** against external IPs and GeoIP data to spot probing on application paths.

| Technique ID | Technique Name | Relevant Dashboard Panels |
| :--- | :--- | :--- |
| `T1595.001` | Active Scanning: Scanning IP Blocks | External Scanners — Internal Hosts Targeted |
| `T1595.002` | Active Scanning: Vulnerability Scanning | Error Requests Over Time, Top Targeted Pages (URIs) |
| `T1046` | Network Service Discovery | Top Blocked Ports (REJECT), Blocked Connections (REJECT) |

---

## 4. Importing into Splunk
1. Go to **Dashboards** -> **Create New Dashboard** in Splunk Enterprise.
2. Open the **Source (`</>`)** view, paste `dashboard.json`, and save.
3. Adjust `index=*` to your specific index name(s) if needed.
