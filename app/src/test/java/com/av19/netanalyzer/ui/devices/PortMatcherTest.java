package com.av19.netanalyzer.ui.devices;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

public class PortMatcherTest {

    @Test
    public void parse_supportsSingleCommaPlusAndRange() {
        assertTrue(PortMatcher.parse("22").valid);
        assertTrue(PortMatcher.parse("80,443,8080").valid);
        assertTrue(PortMatcher.parse("22+443").valid);
        assertTrue(PortMatcher.parse("8000-8100").valid);
        assertTrue(PortMatcher.parse("22,80,8000-8080").valid);
    }

    @Test
    public void parse_rejectsInvalidExpressions() {
        assertFalse(PortMatcher.parse("").valid);
        assertFalse(PortMatcher.parse("0").valid);
        assertFalse(PortMatcher.parse("65536").valid);
        assertFalse(PortMatcher.parse("8080-8000").valid);
        assertFalse(PortMatcher.parse("80-").valid);
        assertFalse(PortMatcher.parse("abc").valid);
    }

    @Test
    public void matchesInclude_honorsOrAndPlusModes() {
        PortMatcher.ParsedExpression commaExpr = PortMatcher.parse("22,443");
        assertTrue(PortMatcher.matchesInclude(Arrays.asList(22, 80), commaExpr, DeviceFilterState.PortMatchMode.ANY));
        assertFalse(PortMatcher.matchesInclude(Arrays.asList(22, 80), commaExpr, DeviceFilterState.PortMatchMode.ALL));
        assertTrue(PortMatcher.matchesInclude(Arrays.asList(22, 443), commaExpr, DeviceFilterState.PortMatchMode.ALL));

        PortMatcher.ParsedExpression plusExpr = PortMatcher.parse("22+80,443");
        assertTrue(PortMatcher.matchesInclude(Arrays.asList(22, 443), plusExpr, DeviceFilterState.PortMatchMode.ANY));
        assertFalse(PortMatcher.matchesInclude(Collections.singletonList(22), plusExpr, DeviceFilterState.PortMatchMode.ANY));
    }

    @Test
    public void collectMatchedPorts_collectsRangeMatches() {
        PortMatcher.ParsedExpression expr = PortMatcher.parse("22,8000-8010");
        Set<Integer> matched = new TreeSet<>();
        PortMatcher.collectMatchedPorts(Arrays.asList(22, 80, 8008, 8443), expr, matched);
        assertEquals(new TreeSet<>(Arrays.asList(22, 8008)), matched);
    }

    @Test
    public void togglePortInExpression_addsAndRemovesCleanly() {
        String expr = PortMatcher.togglePortInExpression("", 22, true);
        assertEquals("22", expr);
        expr = PortMatcher.togglePortInExpression(expr, 80, true);
        assertEquals("22, 80", expr);
        assertTrue(PortMatcher.containsExactPort(expr, 80));
        expr = PortMatcher.togglePortInExpression(expr, 22, false);
        assertEquals("80", expr);
    }

    @Test
    public void matchesNumericComparator_handlesComparisonsAndRanges() {
        assertTrue(PortMatcher.matchesNumericComparator(Collections.emptyList(), "0"));
        assertTrue(PortMatcher.matchesNumericComparator(Arrays.asList(22, 80, 443, 8080), ">3"));
        assertFalse(PortMatcher.matchesNumericComparator(Arrays.asList(22, 80, 443), ">3"));
        assertTrue(PortMatcher.matchesNumericComparator(Arrays.asList(22, 80), "1-3"));
    }
}
