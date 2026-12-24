package com.av19.netanalyzer.discovery;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.utils.CancellationToken;

import org.junit.Test;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

import java.io.StringReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.xml.parsers.DocumentBuilderFactory;

public class WSDiscoveryTest {

    @Test
    public void getName_returnsWsDiscovery() {
        WSDiscovery discovery = new WSDiscovery();
        assertEquals("WS-Discovery", discovery.getName());
    }

    @Test
    public void buildProbeXml_wsd2005Generic_isWellFormedWithUniqueMessageIds() throws Exception {
        String xml1 = WSDiscovery.buildProbeXml(WSDiscovery.NS_WSD_2005, null);
        String xml2 = WSDiscovery.buildProbeXml(WSDiscovery.NS_WSD_2005, null);

        Document doc1 = parseXml(xml1);
        Document doc2 = parseXml(xml2);

        String id1 = getFirstText(doc1, "MessageID");
        String id2 = getFirstText(doc2, "MessageID");
        assertNotNull(id1);
        assertTrue(id1.startsWith("urn:uuid:"));
        assertNotEquals(id1, id2);

        assertEquals(WSDiscovery.NS_WSD_2005 + "/Probe", getFirstText(doc1, "Action"));
        assertEquals("urn:schemas-xmlsoap-org:ws:2005:04:discovery", getFirstText(doc1, "To"));
        assertEquals(1, doc1.getElementsByTagNameNS(WSDiscovery.NS_WSD_2005, "Probe").getLength());
        assertEquals(0, doc1.getElementsByTagNameNS("*", "Types").getLength());
    }

    @Test
    public void buildProbeXml_wsd2005Onvif_containsTypesElement() throws Exception {
        String xml = WSDiscovery.buildProbeXml(WSDiscovery.NS_WSD_2005, WSDiscovery.ONVIF_TYPES_ELEMENT);
        Document doc = parseXml(xml);

        assertEquals(WSDiscovery.NS_WSD_2005 + "/Probe", getFirstText(doc, "Action"));
        assertEquals("urn:schemas-xmlsoap-org:ws:2005:04:discovery", getFirstText(doc, "To"));
        assertEquals("dn:NetworkVideoTransmitter", getFirstText(doc, "Types"));
    }

    @Test
    public void buildProbeXml_wsd2009Generic_isWellFormedWith2009Namespace() throws Exception {
        String xml = WSDiscovery.buildProbeXml(WSDiscovery.NS_WSD_2009, null);
        Document doc = parseXml(xml);

        assertEquals(WSDiscovery.NS_WSD_2009 + "/Probe", getFirstText(doc, "Action"));
        assertEquals("urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01", getFirstText(doc, "To"));
        assertEquals(1, doc.getElementsByTagNameNS(WSDiscovery.NS_WSD_2009, "Probe").getLength());
    }

    @Test
    public void parseAndApply_onvifCameraProbeMatch_extractsAllMetadata() {
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
                + " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
                + " xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\""
                + " xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\">"
                + "<soap:Body>"
                + "<d:ProbeMatches>"
                + "<d:ProbeMatch>"
                + "<wsa:EndpointReference>"
                + "<wsa:Address>urn:uuid:12345678-1234-1234-1234-1234567890ab</wsa:Address>"
                + "</wsa:EndpointReference>"
                + "<d:Types>dn:NetworkVideoTransmitter</d:Types>"
                + "<d:Scopes>onvif://www.onvif.org/type/video_encoder "
                + "onvif://www.onvif.org/name/Front%20Door%20Cam "
                + "onvif://www.onvif.org/hardware/IPC-T240H "
                + "onvif://www.onvif.org/manufacturer/Acme%20Vision "
                + "onvif://www.onvif.org/MAC/aa-bb-cc-dd-ee-ff</d:Scopes>"
                + "<d:XAddrs>http://192.168.1.50/onvif/device_service http://192.168.1.50:8080/onvif/device_service</d:XAddrs>"
                + "<d:MetadataVersion>1</d:MetadataVersion>"
                + "</d:ProbeMatch>"
                + "</d:ProbeMatches>"
                + "</soap:Body>"
                + "</soap:Envelope>";

        WSDiscovery.ProbeMatchResult result = WSDiscovery.parseProbeMatchXml(xml);
        assertNotNull(result);

        DeviceInfo device = new DeviceInfo("192.168.1.50", null, null, new ArrayList<>());
        WSDiscovery.applyProbeMatchToDevice(device, result);

        assertNotNull(device.getHostname());
        assertEquals("Front Door Cam", device.getHostname().getValue());
        assertEquals(0, device.getHostname().getPriority());

        assertNotNull(device.getModel());
        assertEquals("IPC-T240H", device.getModel().getValue());
        assertEquals(0, device.getModel().getPriority());

        assertEquals("Acme Vision", device.getVendor());
        assertEquals("AA:BB:CC:DD:EE:FF", device.getMac());
        assertEquals(Arrays.asList(80, 8080), device.getOpenPorts());

        assertEquals("IP Camera (ONVIF)", device.getExtraDetails().get("device_type"));
        assertEquals("dn:NetworkVideoTransmitter", device.getExtraDetails().get("WSD_TYPES"));
        assertNotNull(device.getExtraDetails().get("WSD_SCOPES"));
        assertNotNull(device.getExtraDetails().get("WSD_XADDRS"));
        assertEquals("urn:uuid:12345678-1234-1234-1234-1234567890ab",
                device.getExtraDetails().get("WSD_ENDPOINT"));
    }

    @Test
    public void parseAndApply_windowsComputerProbeMatch_setsOsAndPort() {
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
                + " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
                + " xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\""
                + " xmlns:wsdp=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\""
                + " xmlns:pub=\"http://schemas.microsoft.com/windows/pub/2005/07\">"
                + "<soap:Body>"
                + "<wsd:ProbeMatches>"
                + "<wsd:ProbeMatch>"
                + "<wsa:EndpointReference>"
                + "<wsa:Address>urn:uuid:aaaa-bbbb-cccc</wsa:Address>"
                + "</wsa:EndpointReference>"
                + "<wsd:Types>wsdp:Device pub:Computer</wsd:Types>"
                + "<wsd:XAddrs>http://192.168.1.25:5357/abcdef</wsd:XAddrs>"
                + "</wsd:ProbeMatch>"
                + "</wsd:ProbeMatches>"
                + "</soap:Body>"
                + "</soap:Envelope>";

        WSDiscovery.ProbeMatchResult result = WSDiscovery.parseProbeMatchXml(xml);
        assertNotNull(result);

        DeviceInfo device = new DeviceInfo("192.168.1.25", null, null, new ArrayList<>());
        WSDiscovery.applyProbeMatchToDevice(device, result);

        assertNotNull(device.getOs());
        assertEquals("Windows", device.getOs().getValue());
        assertEquals(0, device.getOs().getPriority());
        assertEquals(List.of(5357), device.getOpenPorts());
        assertEquals("urn:uuid:aaaa-bbbb-cccc", device.getExtraDetails().get("WSD_ENDPOINT"));
    }

    @Test
    public void parseAndApply_wsdPrinterProbeMatch_setsPrinterTypeAndPort() {
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
                + " xmlns:wsa=\"http://www.w3.org/2005/08/addressing\""
                + " xmlns:d=\"http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01\""
                + " xmlns:wprt=\"http://schemas.microsoft.com/windows/2006/08/wdp/print\">"
                + "<soap:Body>"
                + "<d:ProbeMatches>"
                + "<d:ProbeMatch>"
                + "<wsa:EndpointReference>"
                + "<wsa:Address>urn:uuid:printer-001</wsa:Address>"
                + "</wsa:EndpointReference>"
                + "<d:Types>wprt:PrintDeviceType</d:Types>"
                + "<d:XAddrs>https://192.168.1.40/WSD/DEVICE</d:XAddrs>"
                + "</d:ProbeMatch>"
                + "</d:ProbeMatches>"
                + "</soap:Body>"
                + "</soap:Envelope>";

        WSDiscovery.ProbeMatchResult result = WSDiscovery.parseProbeMatchXml(xml);
        assertNotNull(result);

        DeviceInfo device = new DeviceInfo("192.168.1.40", null, null, new ArrayList<>());
        WSDiscovery.applyProbeMatchToDevice(device, result);

        assertEquals("Printer (WSD)", device.getExtraDetails().get("device_type"));
        assertEquals(List.of(443), device.getOpenPorts());
        assertEquals("urn:uuid:printer-001", device.getExtraDetails().get("WSD_ENDPOINT"));
    }

    @Test
    public void parseProbeMatchXml_malformedOrNonProbeMatch_returnsNull() {
        assertNull(WSDiscovery.parseProbeMatchXml(null));
        assertNull(WSDiscovery.parseProbeMatchXml(""));
        assertNull(WSDiscovery.parseProbeMatchXml("<not-valid-xml"));

        String nonProbeMatch = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\">"
                + "<soap:Body><Hello/></soap:Body>"
                + "</soap:Envelope>";
        assertNull(WSDiscovery.parseProbeMatchXml(nonProbeMatch));
    }

    @Test
    public void buildProbes_respectsIncludeOnvifFlag() {
        List<String> withOnvif = WSDiscovery.buildProbes(true);
        assertEquals(3, withOnvif.size());
        assertTrue(withOnvif.stream().anyMatch(p -> p.contains("NetworkVideoTransmitter")));

        List<String> withoutOnvif = WSDiscovery.buildProbes(false);
        assertEquals(2, withoutOnvif.size());
        assertTrue(withoutOnvif.stream().noneMatch(p -> p.contains("NetworkVideoTransmitter")));
    }

    @Test
    public void decodeScopesString_decodesUrlEncodedSpaces() {
        String raw = "onvif://www.onvif.org/name/Front%20Door%20Cam urn:printer/model/HP%20LaserJet%20Pro%20M404dn";
        assertEquals(
                "onvif://www.onvif.org/name/Front Door Cam urn:printer/model/HP LaserJet Pro M404dn",
                WSDiscovery.decodeScopesString(raw)
        );
    }

    @Test
    public void discover_withCancelledToken_returnsEmptyListImmediately() {
        WSDiscovery discovery = new WSDiscovery(5000, 1000);
        CancellationToken token = new CancellationToken();
        token.cancel();

        List<DeviceInfo> result = discovery.discover(null, token, null);
        assertNotNull(result);
        assertTrue(result.isEmpty());
    }

    private Document parseXml(String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        return factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
    }

    private String getFirstText(Document doc, String localName) {
        NodeList nodes = doc.getElementsByTagNameNS("*", localName);
        if (nodes.getLength() == 0) {
            return null;
        }
        return nodes.item(0).getTextContent();
    }
}
