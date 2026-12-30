package com.av19.netanalyzer.ui.devices;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.List;

public class DeviceQueryParserTest {

    @Test
    public void parse_recognizesPortOperatorsAndNegations() {
        List<DeviceQueryParser.QueryToken> tokens = DeviceQueryParser.parse("port:22,80 -port:443 !:8080");
        assertEquals(3, tokens.size());

        assertEquals(DeviceQueryParser.TokenType.PORT_INCLUDE, tokens.get(0).type);
        assertFalse(tokens.get(0).negated);
        assertNotNull(tokens.get(0).portExpression);

        assertEquals(DeviceQueryParser.TokenType.PORT_EXCLUDE, tokens.get(1).type);
        assertTrue(tokens.get(1).negated);

        assertEquals(DeviceQueryParser.TokenType.PORT_EXCLUDE, tokens.get(2).type);
        assertTrue(tokens.get(2).negated);
    }

    @Test
    public void parse_recognizesAuditOperatorsAndFreeText() {
        List<DeviceQueryParser.QueryToken> tokens = DeviceQueryParser.parse("ip:192.168.1.0/24 proto:snmp -vendor:apple nas");
        assertEquals(4, tokens.size());

        assertEquals(DeviceQueryParser.TokenType.IP, tokens.get(0).type);
        assertEquals("192.168.1.0/24", tokens.get(0).value);

        assertEquals(DeviceQueryParser.TokenType.PROTO, tokens.get(1).type);
        assertEquals("snmp", tokens.get(1).value);

        assertEquals(DeviceQueryParser.TokenType.VENDOR, tokens.get(2).type);
        assertTrue(tokens.get(2).negated);
        assertEquals("apple", tokens.get(2).value);

        assertEquals(DeviceQueryParser.TokenType.FREE_TEXT, tokens.get(3).type);
        assertFalse(tokens.get(3).isStructuredOperator());
    }

    @Test
    public void removeRawToken_removesOnlyTargetToken() {
        String updated = DeviceQueryParser.removeRawToken("port:22 -port:443 nas", "-port:443");
        assertEquals("port:22 nas", updated);
    }
}
