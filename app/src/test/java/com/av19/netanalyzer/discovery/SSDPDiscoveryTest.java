package com.av19.netanalyzer.discovery;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.utils.CancellationToken;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class SSDPDiscoveryTest {

    // ==================== 1. HEADER EXTRACTION ====================

    @Test
    public void extractHeader_caseInsensitiveTrimAndLineAnchored() {
        String response = "HTTP/1.1 200 OK\r\n"
                + "HOST: 239.255.255.250:1900\r\n"
                + "cache-control:   max-age=1800  \r\n"
                + "ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
                + "server: Linux/5.15 UPnP/1.1 LivingRoomTV/2.0\r\n"
                + "LOCATION: http://192.168.1.10:8008/description.xml\r\n"
                + "\r\n";

        assertEquals("urn:schemas-upnp-org:device:MediaRenderer:1", SSDPParser.extractHeader(response, "ST"));
        assertEquals("max-age=1800", SSDPParser.extractHeader(response, "CACHE-CONTROL"));
        assertEquals("Linux/5.15 UPnP/1.1 LivingRoomTV/2.0", SSDPParser.extractHeader(response, "SERVER"));
        assertEquals("http://192.168.1.10:8008/description.xml", SSDPParser.extractHeader(response, "location"));
        assertNull(SSDPParser.extractHeader(response, "WAKEUP"));
    }

    @Test
    public void extractHeader_hostBeforeMissingSt_doesNotHijackSt() {
        String response = "HTTP/1.1 200 OK\r\n"
                + "HOST: 239.255.255.250:1900\r\n"
                + "LOCATION: http://192.168.1.1/desc.xml\r\n"
                + "\r\n";

        assertNull(SSDPParser.extractHeader(response, "ST"));
    }

    // ==================== 2. OS EXTRACTION ====================

    @Test
    public void extractOs_normalizesCommonPlatformsAndRejectsUnspecified() {
        assertEquals("Linux 3.14.28-1.0", SSDPParser.extractOs(
                Collections.singleton("Linux/3.14.28-1.0 UPnP/1.0 Cling/2.0"),
                Collections.emptyList()
        ));
        assertEquals("Windows 10.0", SSDPParser.extractOs(
                Collections.singleton("Microsoft-Windows-NT/10.0 UPnP/1.0 Microsoft-DLNA DLNADOC/1.50"),
                Collections.emptyList()
        ));
        assertEquals("Windows 5.1", SSDPParser.extractOs(
                Collections.singleton("Windows NT/5.1, UPnP/1.0, Portable SDK for UPnP devices"),
                Collections.emptyList()
        ));
        assertEquals("Darwin 20.6.0", SSDPParser.extractOs(
                Collections.singleton("Darwin/20.6.0 UPnP/1.0 MiniUPnPd/2.1"),
                Collections.emptyList()
        ));
        assertEquals("Mac OS X 10.15.7", SSDPParser.extractOs(
                Collections.singleton("Mac OS X/10.15.7 UPnP/1.1 AirServer/5.5"),
                Collections.emptyList()
        ));
        assertEquals("FreeRTOS 10.4.3", SSDPParser.extractOs(
                Collections.singleton("FreeRTOS/10.4.3 UPnP/1.0 IoTDevice/1.0"),
                Collections.emptyList()
        ));
        assertNull(SSDPParser.extractOs(
                Collections.singleton("Unspecified, UPnP/1.0, Unspecified"),
                Collections.emptyList()
        ));
    }

    // ==================== 3. DENON / HEOS AVR XML ====================

    @Test
    public void parse_denonHeosAvrXml_extractsVendorPortsServicesAndKeepsRootMetadata() {
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<root xmlns=\"urn:schemas-upnp-org:device-1-0\""
                + " xmlns:dm=\"urn:schemas-denon-com:device-info\">"
                + "  <specVersion><major>1</major><minor>0</minor></specVersion>"
                + "  <device>"
                + "    <deviceType>urn:schemas-denon-com:device:AiosDevice:1</deviceType>"
                + "    <friendlyName>Living Room Denon</friendlyName>"
                + "    <manufacturer>Denon</manufacturer>"
                + "    <manufacturerURL>http://www.denon.com</manufacturerURL>"
                + "    <modelName>AVR-X1700H</modelName>"
                + "    <modelNumber>Aios 5.0V</modelNumber>"
                + "    <serialNumber>DBCG0123456789</serialNumber>"
                + "    <UDN>uuid:550e8400-e29b-41d4-a716-446655440000</UDN>"
                + "    <presentationURL>http://192.168.1.30:8080/index.html</presentationURL>"
                + "    <dm:WebAPIPort>8080</dm:WebAPIPort>"
                + "    <dm:AudysseyPort>1256</dm:AudysseyPort>"
                + "    <serviceList>"
                + "      <service>"
                + "        <serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>"
                + "        <controlURL>/AVTransport/control</controlURL>"
                + "      </service>"
                + "      <service>"
                + "        <serviceType>urn:schemas-tencent-com:service:QPlay:2</serviceType>"
                + "        <controlURL>/QPlay/control</controlURL>"
                + "      </service>"
                + "      <service>"
                + "        <serviceType>urn:schemas-denon-com:service:ACT:1</serviceType>"
                + "        <controlURL>/ACT/control</controlURL>"
                + "      </service>"
                + "      <service>"
                + "        <serviceType>urn:schemas-denon-com:service:ZoneControl:1</serviceType>"
                + "        <controlURL>/ZoneControl/control</controlURL>"
                + "      </service>"
                + "    </serviceList>"
                + "    <deviceList>"
                + "      <device>"
                + "        <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>"
                + "        <friendlyName>Nested Sub Renderer</friendlyName>"
                + "        <UDN>uuid:11111111-1111-4111-8111-111111111111</UDN>"
                + "      </device>"
                + "    </deviceList>"
                + "  </device>"
                + "</root>";

        SSDPParser.RawSsdpData raw = new SSDPParser.RawSsdpData("192.168.1.30");
        raw.servers.add("Linux/3.14 UPnP/1.0 Denon/1.0");
        raw.locations.add("http://192.168.1.30:60006/upnp/desc/aios_device/aios_device.xml");
        raw.xmlDocuments.add(new SSDPParser.XmlDocumentEntry(
                "http://192.168.1.30:60006/upnp/desc/aios_device/aios_device.xml", xml));

        SSDPParser.ParsedDevice parsed = SSDPParser.parse(raw);

        assertTrue(parsed.xmlParsed);
        assertTrue(parsed.isCoreComplete());
        assertEquals("Living Room Denon", parsed.friendlyName);
        assertEquals("Denon", parsed.manufacturer);
        assertEquals("Denon AVR-X1700H Aios 5.0V", parsed.model);
        assertEquals("DBCG0123456789", parsed.serialNumber);
        assertEquals("uuid:550e8400-e29b-41d4-a716-446655440000", parsed.udn);
        assertEquals("Linux 3.14", parsed.os);
        assertEquals("Audio / Speaker (UPnP)", parsed.deviceType);
        assertNull("UUID v4 must not yield a fake MAC", parsed.mac);

        assertTrue(parsed.ports.contains(1256));
        assertTrue(parsed.ports.contains(8080));
        assertTrue(parsed.ports.contains(60006));
        assertFalse("External manufacturerURL must not add port 80", parsed.ports.contains(80));
        assertEquals("WebAPI", parsed.portDescriptions.get(8080));
        assertEquals("Audyssey", parsed.portDescriptions.get(1256));

        String summary = SSDPParser.formatServicesSummary(parsed.services, 10);
        assertNotNull(summary);
        assertTrue(summary.contains("AVTransport v1"));
        assertTrue(summary.contains("QPlay v2"));
        assertTrue(summary.contains("ACT v1"));
        assertTrue(summary.contains("ZoneControl v1"));
    }

    // ==================== 4. MULTI-LOCATION MERGE ====================

    @Test
    public void parse_multiLocationSmartTv_mergesDialAndMediaRendererAndWakeupMac() {
        String dialXml = "<?xml version=\"1.0\"?>"
                + "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">"
                + "  <device>"
                + "    <deviceType>urn:dial-multiscreen-org:device:dial:1</deviceType>"
                + "    <friendlyName>LivingRoom TV</friendlyName>"
                + "    <manufacturer>Samsung</manufacturer>"
                + "    <modelName>QN65Q80A</modelName>"
                + "    <UDN>uuid:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee</UDN>"
                + "  </device>"
                + "</root>";

        String dmrXml = "<?xml version=\"1.0\"?>"
                + "<root xmlns=\"urn:schemas-upnp-org:device-1-0\""
                + " xmlns:sec=\"http://www.sec.co.kr/dlna\">"
                + "  <device>"
                + "    <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>"
                + "    <friendlyName>LivingRoom TV</friendlyName>"
                + "    <manufacturer>Samsung Electronics</manufacturer>"
                + "    <modelName>QN65Q80A</modelName>"
                + "    <modelNumber>Tizen 6.0</modelNumber>"
                + "    <serialNumber>SAMTV-9999</serialNumber>"
                + "    <serviceList>"
                + "      <service>"
                + "        <serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>"
                + "        <controlURL>/upnp/control/RenderingControl1</controlURL>"
                + "      </service>"
                + "    </serviceList>"
                + "  </device>"
                + "</root>";

        String dialLoc = "http://192.168.1.50:8008/ssdp/device-desc.xml";
        String dmrLoc = "http://192.168.1.50:52323/dmr.xml";

        Map<String, Set<String>> locToSts = new HashMap<>();
        locToSts.put(dialLoc, new LinkedHashSet<>(Collections.singleton("urn:dial-multiscreen-org:service:dial:1")));
        locToSts.put(dmrLoc, new LinkedHashSet<>(Collections.singleton("urn:schemas-upnp-org:device:MediaRenderer:1")));

        List<String> prioritized = SSDPParser.prioritizeLocations(Arrays.asList(dialLoc, dmrLoc), locToSts, 5);
        assertEquals(dmrLoc, prioritized.get(0));

        SSDPParser.RawSsdpData raw = new SSDPParser.RawSsdpData("192.168.1.50");
        raw.servers.add("Linux/4.19 UPnP/1.1 Tizen/6.0");
        raw.locations.add(dialLoc);
        raw.locations.add(dmrLoc);
        raw.wakeups.add("MAC=aa:bb:cc:dd:ee:ff;Timeout=10");
        raw.applicationUrls.add("http://192.168.1.50:8001/ws/app/");
        raw.sts.add("urn:dial-multiscreen-org:service:dial:1");
        raw.xmlDocuments.add(new SSDPParser.XmlDocumentEntry(dialLoc, dialXml));
        raw.xmlDocuments.add(new SSDPParser.XmlDocumentEntry(dmrLoc, dmrXml));

        SSDPParser.ParsedDevice parsed = SSDPParser.parse(raw);

        assertEquals("LivingRoom TV", parsed.friendlyName);
        assertEquals("Samsung", parsed.manufacturer);
        assertEquals("Samsung QN65Q80A Tizen 6.0", parsed.model);
        assertEquals("SAMTV-9999", parsed.serialNumber);
        assertEquals("AA:BB:CC:DD:EE:FF", parsed.mac);
        assertEquals("Media Renderer (UPnP)", parsed.deviceType);
        assertTrue(parsed.ports.contains(8001));
        assertTrue(parsed.ports.contains(8008));
        assertTrue(parsed.ports.contains(52323));

        String summary = SSDPParser.formatServicesSummary(parsed.services, 10);
        assertNotNull(summary);
        assertTrue(summary.contains("RenderingControl v1"));
        assertTrue(summary.contains("DIAL v1"));
    }

    // ==================== 5. ROUTER IGD NESTED DEVICE LIST ====================

    @Test
    public void parse_routerIgdWithTwoLevelNesting_preservesRootAndCollectsWanService() {
        String xml = "<?xml version=\"1.0\"?>"
                + "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">"
                + "  <device>"
                + "    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
                + "    <friendlyName>Archer AX55</friendlyName>"
                + "    <manufacturer>TP-Link</manufacturer>"
                + "    <manufacturerURL>http://www.tp-link.com</manufacturerURL>"
                + "    <modelName>Archer AX55</modelName>"
                + "    <modelNumber>1.0</modelNumber>"
                + "    <UDN>uuid:12345678-1234-4234-8234-123456789abc</UDN>"
                + "    <deviceList>"
                + "      <device>"
                + "        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>"
                + "        <friendlyName>WANDevice</friendlyName>"
                + "        <deviceList>"
                + "          <device>"
                + "            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>"
                + "            <friendlyName>WANConnectionDevice</friendlyName>"
                + "            <serviceList>"
                + "              <service>"
                + "                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
                + "                <controlURL>/ctl/IPConn</controlURL>"
                + "              </service>"
                + "            </serviceList>"
                + "          </device>"
                + "        </deviceList>"
                + "      </device>"
                + "    </deviceList>"
                + "  </device>"
                + "</root>";

        SSDPParser.RawSsdpData raw = new SSDPParser.RawSsdpData("192.168.1.1");
        raw.locations.add("http://192.168.1.1:1900/igd.xml");
        raw.servers.add("OpenWrt/22.03 UPnP/1.1 MiniUPnPd/2.3.0");
        raw.xmlDocuments.add(new SSDPParser.XmlDocumentEntry("http://192.168.1.1:1900/igd.xml", xml));

        SSDPParser.ParsedDevice parsed = SSDPParser.parse(raw);

        assertEquals("Archer AX55", parsed.friendlyName);
        assertEquals("TP-Link", parsed.manufacturer);
        assertEquals("TP-Link Archer AX55", parsed.model);
        assertEquals("Router / Gateway (UPnP)", parsed.deviceType);
        assertTrue(parsed.ports.contains(1900));
        assertFalse("External manufacturerURL must not add port 80", parsed.ports.contains(80));
        assertTrue(SSDPParser.formatServicesSummary(parsed.services, 10).contains("WANIPConnection v1"));
    }

    // ==================== 6. MALFORMED XML RESILIENCE ====================

    @Test
    public void parse_unescapedAmpersandAndTruncatedXml_recoversFields() {
        String bareAmpXml = "<?xml version=\"1.0\"?>"
                + "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">"
                + "  <device>"
                + "    <friendlyName>R&D Canon Printer</friendlyName>"
                + "    <manufacturer>Canon</manufacturer>"
                + "    <modelName>PIXMA TS6420</modelName>"
                + "  </device>"
                + "</root>";

        SSDPParser.RawSsdpData rawAmp = new SSDPParser.RawSsdpData("192.168.1.60");
        rawAmp.xmlDocuments.add(new SSDPParser.XmlDocumentEntry("http://192.168.1.60:80/desc.xml", bareAmpXml));
        SSDPParser.ParsedDevice parsedAmp = SSDPParser.parse(rawAmp);

        assertTrue(parsedAmp.xmlParsed);
        assertEquals("R&D Canon Printer", parsedAmp.friendlyName);
        assertEquals("Canon", parsedAmp.manufacturer);
        assertEquals("Canon PIXMA TS6420", parsedAmp.model);

        String truncatedXml = "<root><device>"
                + "<friendlyName>Broken IoT Plug</friendlyName>"
                + "<manufacturer>Acme</manufacturer>"
                + "<modelName>SP-100</modelName>"
                + "<X_ApiPort>9090</X_ApiPort>"
                + "<serviceList><service><serviceType>urn:acme:service:SwitchPower:1</serviceType>";

        SSDPParser.RawSsdpData rawTrunc = new SSDPParser.RawSsdpData("192.168.1.61");
        rawTrunc.xmlDocuments.add(new SSDPParser.XmlDocumentEntry("http://192.168.1.61:8080/desc.xml", truncatedXml));
        SSDPParser.ParsedDevice parsedTrunc = SSDPParser.parse(rawTrunc);

        assertTrue(parsedTrunc.xmlParsed);
        assertEquals("Broken IoT Plug", parsedTrunc.friendlyName);
        assertEquals("Acme", parsedTrunc.manufacturer);
        assertEquals("Acme SP-100", parsedTrunc.model);
        assertTrue(parsedTrunc.ports.contains(9090));
        assertTrue(SSDPParser.formatServicesSummary(parsedTrunc.services, 10).contains("SwitchPower v1"));
    }

    // ==================== 7. MAC EXTRACTION SAFETY ====================

    @Test
    public void parse_macExtractionPriorityAndUuidValidation() {
        // UUID v1 unicast node extracts MAC
        assertEquals("A4:5E:60:C1:23:45", SSDPParser.extractMacFromUuid("uuid:12345678-1234-11eb-8000-a45e60c12345"));
        // UUID v4 must be rejected
        assertNull(SSDPParser.extractMacFromUuid("uuid:550e8400-e29b-41d4-a716-446655440000"));
        // UUID v1 with multicast bit (first byte 0xA5 has bit 0 set) must be rejected
        assertNull(SSDPParser.extractMacFromUuid("uuid:12345678-1234-11eb-8000-a55e60c12345"));

        // Priority: WAKEUP > XML tag > serialNumber > UUID v1
        String xml = "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">"
                + "  <device>"
                + "    <friendlyName>Test</friendlyName>"
                + "    <wlanMac>11:22:33:44:55:66</wlanMac>"
                + "    <serialNumber>AA-BB-CC-DD-EE-00</serialNumber>"
                + "    <UDN>uuid:12345678-1234-11eb-8000-a45e60c12345</UDN>"
                + "  </device>"
                + "</root>";

        SSDPParser.RawSsdpData withWakeup = new SSDPParser.RawSsdpData("192.168.1.70");
        withWakeup.wakeups.add("MAC=00:11:22:33:44:55");
        withWakeup.xmlDocuments.add(new SSDPParser.XmlDocumentEntry("http://192.168.1.70/d.xml", xml));
        assertEquals("00:11:22:33:44:55", SSDPParser.parse(withWakeup).mac);

        SSDPParser.RawSsdpData withXmlTag = new SSDPParser.RawSsdpData("192.168.1.70");
        withXmlTag.xmlDocuments.add(new SSDPParser.XmlDocumentEntry("http://192.168.1.70/d.xml", xml));
        assertEquals("11:22:33:44:55:66", SSDPParser.parse(withXmlTag).mac);

        String serialOnlyXml = "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">"
                + "  <device>"
                + "    <serialNumber>aa-bb-cc-dd-ee-00</serialNumber>"
                + "    <UDN>uuid:12345678-1234-11eb-8000-a45e60c12345</UDN>"
                + "  </device>"
                + "</root>";
        SSDPParser.RawSsdpData withSerial = new SSDPParser.RawSsdpData("192.168.1.70");
        withSerial.xmlDocuments.add(new SSDPParser.XmlDocumentEntry("http://192.168.1.70/d.xml", serialOnlyXml));
        assertEquals("AA:BB:CC:DD:EE:00", SSDPParser.parse(withSerial).mac);
    }

    // ==================== 8. VENDOR INFERENCE & ALTERNATE NAME ====================

    @Test
    public void parse_missingManufacturer_infersFromUrlOrNamespaceAndUsesRoomName() {
        String xml = "<root xmlns=\"urn:schemas-upnp-org:device-1-0\""
                + " xmlns:s=\"urn:schemas-sonos-com:device-1-0\">"
                + "  <device>"
                + "    <deviceType>urn:schemas-upnp-org:device:ZonePlayer:1</deviceType>"
                + "    <roomName>Kitchen Speaker</roomName>"
                + "    <manufacturerURL>http://www.sonos.com</manufacturerURL>"
                + "    <modelName>Sonos One</modelName>"
                + "    <modelNumber>S13</modelNumber>"
                + "  </device>"
                + "</root>";

        SSDPParser.RawSsdpData raw = new SSDPParser.RawSsdpData("192.168.1.80");
        raw.xmlDocuments.add(new SSDPParser.XmlDocumentEntry("http://192.168.1.80:1400/xml/device_description.xml", xml));
        SSDPParser.ParsedDevice parsed = SSDPParser.parse(raw);

        assertEquals("Sonos", parsed.manufacturer);
        assertEquals("Kitchen Speaker", parsed.friendlyName);
        assertEquals("Sonos One S13", parsed.model);
        assertEquals("Audio / Speaker (UPnP)", parsed.deviceType);
        assertTrue(parsed.ports.contains(1400));

        // Namespace-only inference (no manufacturer and no manufacturerURL)
        String nsOnlyXml = "<root xmlns=\"urn:schemas-upnp-org:device-1-0\""
                + " xmlns:s=\"urn:schemas-sonos-com:device-1-0\">"
                + "  <device><friendlyName>Bedroom</friendlyName><modelName>Beam</modelName></device>"
                + "</root>";
        SSDPParser.RawSsdpData rawNs = new SSDPParser.RawSsdpData("192.168.1.81");
        rawNs.xmlDocuments.add(new SSDPParser.XmlDocumentEntry("http://192.168.1.81:1400/d.xml", nsOnlyXml));
        assertEquals("Sonos", SSDPParser.parse(rawNs).manufacturer);
    }

    // ==================== 9. APPLY TO DEVICE INFO & CANCELLED DISCOVER ====================

    @Test
    public void applyParsedDevice_populatesDeviceInfoFieldsPrioritiesAndSortedPorts() {
        SSDPParser.ParsedDevice parsed = new SSDPParser.ParsedDevice();
        parsed.friendlyName = "LivingRoom TV";
        parsed.manufacturer = "Sony";
        parsed.model = "Sony BRAVIA-XR-55";
        parsed.os = "Linux 5.15";
        parsed.mac = "AA:BB:CC:DD:EE:FF";
        parsed.udn = "uuid:1234";
        parsed.serialNumber = "TV-001";
        parsed.deviceType = "Media Renderer (UPnP)";
        parsed.presentationUrl = "http://192.168.1.90/";
        parsed.ports.add(8008);
        parsed.ports.add(80);
        parsed.services.add(new SSDPParser.ParsedService("AVTransport", "1", 8008, null));

        DeviceInfo device = new DeviceInfo("192.168.1.90", null, null, new ArrayList<>(Collections.singletonList(443)));
        SSDPDiscovery.applyParsedDevice(device, parsed);

        assertEquals("LivingRoom TV", device.getHostname().getValue());
        assertEquals(1, device.getHostname().getPriority());
        assertEquals("Sony", device.getVendor());
        assertEquals("Sony BRAVIA-XR-55", device.getModel().getValue());
        assertEquals(1, device.getModel().getPriority());
        assertEquals("Linux 5.15", device.getOs().getValue());
        assertEquals(1, device.getOs().getPriority());
        assertEquals("AA:BB:CC:DD:EE:FF", device.getMac());
        assertEquals(Arrays.asList(80, 443, 8008), device.getOpenPorts());

        assertEquals("uuid:1234", device.getExtraDetails().get("udn"));
        assertEquals("TV-001", device.getExtraDetails().get("serial_number"));
        assertEquals("Media Renderer (UPnP)", device.getExtraDetails().get("device_type"));
        assertEquals("AVTransport v1 (:8008)", device.getExtraDetails().get("ssdp_services"));
        assertEquals("http://192.168.1.90/", device.getExtraDetails().get("presentation_url"));
    }

    @Test
    public void parse_deduplicatesServiceWithAndWithoutPort_andPrefersLocationPortOverImplicitUrlBase() {
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">"
                + "  <URLBase>http://192.168.0.225/</URLBase>"
                + "  <device>"
                + "    <deviceType>urn:schemas-upnp-org:device:MediaServer:1</deviceType>"
                + "    <friendlyName>SYNOLOGY-NAS</friendlyName>"
                + "    <manufacturer>Synology</manufacturer>"
                + "    <modelName>DS920+</modelName>"
                + "    <serviceList>"
                + "      <service>"
                + "        <serviceType>urn:schemas-upnp-org:service:ContentDirectory:1</serviceType>"
                + "        <controlURL>/ContentDirectory/control</controlURL>"
                + "      </service>"
                + "    </serviceList>"
                + "  </device>"
                + "</root>";

        SSDPParser.RawSsdpData raw = new SSDPParser.RawSsdpData("192.168.0.225");
        raw.locations.add("http://192.168.0.225:5000/description.xml");
        raw.sts.add("urn:schemas-upnp-org:service:ContentDirectory:1");
        raw.usns.add("uuid:abc::urn:schemas-upnp-org:service:ContentDirectory:1");
        raw.xmlDocuments.add(new SSDPParser.XmlDocumentEntry("http://192.168.0.225:5000/description.xml", xml));

        SSDPParser.ParsedDevice parsed = SSDPParser.parse(raw);
        assertEquals(1, parsed.services.size());
        assertEquals("ContentDirectory", parsed.services.get(0).name);
        assertEquals(Integer.valueOf(5000), parsed.services.get(0).port);
        assertEquals("ContentDirectory v1 (:5000)", SSDPParser.formatServicesSummary(parsed.services, 8));
    }

    @Test
    public void discover_withCancelledToken_returnsEmptyListImmediately() {
        SSDPDiscovery discovery = new SSDPDiscovery(5000, 1500, 3000, 50);
        CancellationToken token = new CancellationToken();
        token.cancel();

        List<DeviceInfo> result = discovery.discover(null, token, null);
        assertNotNull(result);
        assertTrue(result.isEmpty());
    }
}
