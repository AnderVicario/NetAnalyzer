package com.av19.netanalyzer.ui.devices;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.app.Activity;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;
import androidx.recyclerview.widget.SimpleItemAnimator;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.utils.NetUtils;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.annotation.GraphicsMode;
import org.robolectric.shadows.ShadowLooper;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;

@RunWith(RobolectricTestRunner.class)
public class DeviceAdapterTest {

    private Activity activity;
    private RecyclerView recyclerView;
    private DeviceAdapter adapter;

    @Before
    public void setUp() {
        activity = Robolectric.buildActivity(Activity.class).setup().get();
        activity.setTheme(R.style.Theme_NetAnalyzer_Dark);

        recyclerView = new RecyclerView(activity);
        recyclerView.setLayoutManager(new LinearLayoutManager(activity));
        RecyclerView.ItemAnimator itemAnimator = recyclerView.getItemAnimator();
        if (itemAnimator instanceof SimpleItemAnimator) {
            ((SimpleItemAnimator) itemAnimator).setSupportsChangeAnimations(false);
        }

        adapter = new DeviceAdapter(Arrays.asList(buildTallDevice("192.168.0.10"), buildShortDevice("192.168.0.20")));
        recyclerView.setAdapter(adapter);
        activity.setContentView(recyclerView);

        layoutRecyclerView();
    }

    @Test
    public void switchingFromTallToShortDevice_collapsesTallAndExpandsShortToExactHeight() {
        DeviceAdapter.DeviceViewHolder tallHolder =
                (DeviceAdapter.DeviceViewHolder) recyclerView.findViewHolderForAdapterPosition(0);
        DeviceAdapter.DeviceViewHolder shortHolder =
                (DeviceAdapter.DeviceViewHolder) recyclerView.findViewHolderForAdapterPosition(1);
        assertNotNull(tallHolder);
        assertNotNull(shortHolder);

        View tallButton = tallHolder.itemView.findViewById(R.id.buttonPanel);
        View tallDetails = tallHolder.itemView.findViewById(R.id.details_panel);
        View shortButton = shortHolder.itemView.findViewById(R.id.buttonPanel);
        View shortDetails = shortHolder.itemView.findViewById(R.id.details_panel);

        // Expand tall device
        tallButton.performClick();
        assertEquals(0, adapter.getExpandedPosition());
        assertTrue("Expected positive expanded height estimate", adapter.getLastExpandedExpectedHeight() > 0);
        drainAnimations();
        layoutRecyclerView();

        assertEquals(View.VISIBLE, tallDetails.getVisibility());
        assertEquals(ViewGroup.LayoutParams.WRAP_CONTENT, tallDetails.getLayoutParams().height);
        int tallHeight = tallDetails.getMeasuredHeight();
        assertTrue("Expected tall details height > 0, got " + tallHeight, tallHeight > 0);

        // Switch to short device
        shortButton.performClick();
        assertEquals(1, adapter.getExpandedPosition());
        assertTrue("Expected positive expanded height estimate for short device", adapter.getLastExpandedExpectedHeight() > 0);
        drainAnimations();
        layoutRecyclerView();

        assertEquals(View.GONE, tallDetails.getVisibility());
        assertEquals(0, tallDetails.getLayoutParams().height);

        assertEquals(View.VISIBLE, shortDetails.getVisibility());
        assertEquals(ViewGroup.LayoutParams.WRAP_CONTENT, shortDetails.getLayoutParams().height);
        int shortHeight = shortDetails.getMeasuredHeight();
        assertTrue("Expected short details height > 0, got " + shortHeight, shortHeight > 0);
        assertTrue(
                "Expected shortHeight (" + shortHeight + ") < tallHeight (" + tallHeight + ")",
                shortHeight < tallHeight
        );
    }

    @Test
    public void rebindingPreviouslyExpandedTallHolderToShortDevice_usesShortHeight() {
        // Expand tall device at position 0 and record its height
        DeviceAdapter.DeviceViewHolder tallHolder =
                (DeviceAdapter.DeviceViewHolder) recyclerView.findViewHolderForAdapterPosition(0);
        assertNotNull(tallHolder);
        tallHolder.itemView.findViewById(R.id.buttonPanel).performClick();
        drainAnimations();
        layoutRecyclerView();
        int tallHeight = tallHolder.itemView.findViewById(R.id.details_panel).getMeasuredHeight();
        assertTrue(tallHeight > 0);

        // Replace position 0 with a short device so RecyclerView reuses the same holder slot
        adapter.updateDevices(Arrays.asList(buildShortDevice("192.168.0.10"), buildTallDevice("192.168.0.20")));
        layoutRecyclerView();

        DeviceAdapter.DeviceViewHolder reusedHolder =
                (DeviceAdapter.DeviceViewHolder) recyclerView.findViewHolderForAdapterPosition(0);
        assertNotNull(reusedHolder);
        View reusedDetails = reusedHolder.itemView.findViewById(R.id.details_panel);
        assertEquals(View.GONE, reusedDetails.getVisibility());
        assertEquals(0, reusedDetails.getLayoutParams().height);

        reusedHolder.itemView.findViewById(R.id.buttonPanel).performClick();
        drainAnimations();
        layoutRecyclerView();

        assertEquals(View.VISIBLE, reusedDetails.getVisibility());
        assertEquals(ViewGroup.LayoutParams.WRAP_CONTENT, reusedDetails.getLayoutParams().height);
        int shortHeight = reusedDetails.getMeasuredHeight();
        assertTrue(shortHeight > 0);
        assertTrue(
                "Expected reused shortHeight (" + shortHeight + ") < tallHeight (" + tallHeight + ")",
                shortHeight < tallHeight
        );
    }

    @Test
    public void onViewRecycled_cancelsRunningExpandAnimationCleanly() {
        DeviceAdapter.DeviceViewHolder tallHolder =
                (DeviceAdapter.DeviceViewHolder) recyclerView.findViewHolderForAdapterPosition(0);
        assertNotNull(tallHolder);

        View tallButton = tallHolder.itemView.findViewById(R.id.buttonPanel);
        View tallDetails = tallHolder.itemView.findViewById(R.id.details_panel);

        tallButton.performClick();
        // Recycle immediately while animation is pending/running
        adapter.onViewRecycled(tallHolder);
        // Rebind as collapsed short item
        adapter.onBindViewHolder(tallHolder, 1);
        drainAnimations();
        layoutRecyclerView();

        assertEquals(View.GONE, tallDetails.getVisibility());
        assertEquals(0, tallDetails.getLayoutParams().height);
    }

    @Test
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    public void allInfoPills_haveUniformMeasuredHeight() {
        DeviceInfo device = new DeviceInfo(
                "192.168.0.50",
                "AA:BB:CC:DD:EE:50",
                "Example Vendor",
                Arrays.asList(80, 443)
        );
        device.setIsCurrent(true);
        device.setIsDNS(true);
        device.addDetail("device_type", "Phone (Quick Share)");
        device.addDetail("mdns_services", "Quick Share,_http._tcp");

        adapter.updateDevices(Collections.singletonList(device));
        layoutRecyclerView();

        DeviceAdapter.DeviceViewHolder holder =
                (DeviceAdapter.DeviceViewHolder) recyclerView.findViewHolderForAdapterPosition(0);
        assertNotNull(holder);

        holder.itemView.findViewById(R.id.buttonPanel).performClick();
        drainAnimations();
        layoutRecyclerView();

        TextView headerTag = holder.itemView.findViewById(R.id.device_tag);
        assertEquals(View.VISIBLE, headerTag.getVisibility());
        int expectedHeight = headerTag.getMeasuredHeight();
        float density = activity.getResources().getDisplayMetrics().density;
        int minExpectedHeight = Math.round(24 * density);
        int maxExpectedHeight = Math.round(32 * density);
        assertTrue(
                "Expected compact header tag height in [" + minExpectedHeight + ", " + maxExpectedHeight + "], got " + expectedHeight,
                expectedHeight >= minExpectedHeight && expectedHeight <= maxExpectedHeight
        );
        assertPillMetrics("headerTag", headerTag, expectedHeight);

        ViewGroup expandedBadges = holder.itemView.findViewById(R.id.expanded_badges_container);
        assertEquals(3, expandedBadges.getChildCount());
        for (int i = 0; i < expandedBadges.getChildCount(); i++) {
            TextView pill = (TextView) expandedBadges.getChildAt(i);
            assertPillMetrics("expandedBadge[" + i + "]=" + pill.getText(), pill, expectedHeight);
        }

        ViewGroup servicesGroup = holder.itemView.findViewById(R.id.services_chip_group);
        assertTrue("Expected at least 1 service pill", servicesGroup.getChildCount() >= 1);
        for (int i = 0; i < servicesGroup.getChildCount(); i++) {
            TextView pill = (TextView) servicesGroup.getChildAt(i);
            assertPillMetrics("servicePill[" + i + "]=" + pill.getText(), pill, expectedHeight);
        }

        ViewGroup portsGroup = holder.itemView.findViewById(R.id.ports_chip_group);
        assertTrue("Expected at least 1 port pill", portsGroup.getChildCount() >= 1);
        for (int i = 0; i < portsGroup.getChildCount(); i++) {
            TextView pill = (TextView) portsGroup.getChildAt(i);
            assertPillMetrics("portPill[" + i + "]=" + pill.getText(), pill, expectedHeight);
        }
    }

    private static void assertPillMetrics(String label, TextView pill, int expectedHeight) {
        assertEquals(label + " measuredHeight", expectedHeight, pill.getMeasuredHeight());
        assertEquals(label + " gravity", Gravity.CENTER, pill.getGravity());
        assertEquals(label + " vertical padding equal", pill.getPaddingTop(), pill.getPaddingBottom());
    }

    @Test
    public void clickingPortPill_invokesOnPortClickListener() {
        List<String> clicked = new ArrayList<>();
        adapter.setOnPortClickListener((device, portChip) ->
                clicked.add(device.ip + ":" + portChip.port + ":" + portChip.serviceName));

        DeviceInfo device = new DeviceInfo("192.168.0.77", null, "Router", Arrays.asList(80, 8080));
        adapter.updateDevices(Collections.singletonList(device));
        layoutRecyclerView();

        DeviceAdapter.DeviceViewHolder holder =
                (DeviceAdapter.DeviceViewHolder) recyclerView.findViewHolderForAdapterPosition(0);
        assertNotNull(holder);

        holder.itemView.findViewById(R.id.buttonPanel).performClick();
        drainAnimations();
        layoutRecyclerView();

        ViewGroup portsGroup = holder.itemView.findViewById(R.id.ports_chip_group);
        assertEquals(2, portsGroup.getChildCount());
        assertTrue(portsGroup.getChildAt(0).isClickable());
        portsGroup.getChildAt(0).performClick();
        portsGroup.getChildAt(1).performClick();

        assertEquals(2, clicked.size());
        assertEquals("192.168.0.77:80:HTTP", clicked.get(0));
        assertEquals("192.168.0.77:8080:HTTP-PROXY", clicked.get(1));
    }

    @Test
    public void updateFilteredDevices_showsMatchedPortsCollapsedAndPreservesSortOrder() {
        DeviceInfo twoPorts = new DeviceInfo("192.168.0.5", null, "Router", Arrays.asList(22, 80));
        DeviceInfo threePorts = new DeviceInfo("192.168.0.50", null, "NAS", Arrays.asList(22, 80, 443));

        DeviceFilterState state = new DeviceFilterState();
        state.setQuery("port:22");
        state.setSortOrder(DeviceFilterState.SortOrder.OPEN_PORTS_DESC);

        DeviceFilter.FilterResult result = DeviceFilter.filter(activity, Arrays.asList(twoPorts, threePorts), state);
        adapter.updateFilteredDevices(result);
        layoutRecyclerView();

        // First item must be 192.168.0.50 (3 ports > 2 ports)
        DeviceAdapter.DeviceViewHolder firstHolder =
                (DeviceAdapter.DeviceViewHolder) recyclerView.findViewHolderForAdapterPosition(0);
        assertNotNull(firstHolder);
        TextView subtitle = firstHolder.itemView.findViewById(R.id.subtitleTextView);
        assertEquals("192.168.0.50", subtitle.getText().toString());

        ViewGroup matchedPorts = firstHolder.itemView.findViewById(R.id.matched_ports_container);
        assertEquals(View.VISIBLE, matchedPorts.getVisibility());
        assertEquals(1, matchedPorts.getChildCount());
        assertTrue(((TextView) matchedPorts.getChildAt(0)).getText().toString().contains("22"));

        // Expanding hides the collapsed matched_ports_container
        firstHolder.itemView.findViewById(R.id.buttonPanel).performClick();
        drainAnimations();
        layoutRecyclerView();
        assertEquals(View.GONE, matchedPorts.getVisibility());
    }

    @Test
    public void getPortDescriptions_readsTop1000AssetComments() {
        List<String> httpDesc = NetUtils.getPortDescriptions(activity, "top1000.txt", 80);
        assertEquals(Collections.singletonList("World Wide Web HTTP"), httpDesc);

        List<String> proxyDesc = NetUtils.getPortDescriptions(activity, "top1000.txt", 8080);
        assertTrue("Expected multiple descriptions for port 8080, got " + proxyDesc, proxyDesc.size() >= 2);
        assertTrue(proxyDesc.contains("http-alt"));

        List<String> telnetDesc = NetUtils.getPortDescriptions(activity, "top1000.txt", 23);
        assertTrue("Expected no description for port 23 in top1000.txt, got " + telnetDesc, telnetDesc.isEmpty());
    }

    private void layoutRecyclerView() {
        int widthSpec = View.MeasureSpec.makeMeasureSpec(1080, View.MeasureSpec.EXACTLY);
        int heightSpec = View.MeasureSpec.makeMeasureSpec(2400, View.MeasureSpec.EXACTLY);
        recyclerView.measure(widthSpec, heightSpec);
        recyclerView.layout(0, 0, 1080, 2400);
    }

    private void drainAnimations() {
        ShadowLooper mainLooper = Shadows.shadowOf(Looper.getMainLooper());
        for (int i = 0; i < 40; i++) {
            mainLooper.idleFor(20, TimeUnit.MILLISECONDS);
        }
        mainLooper.idle();
    }

    private static DeviceInfo buildTallDevice(String ip) {
        DeviceInfo d = new DeviceInfo(
                ip,
                "AA:BB:CC:DD:EE:01",
                "Example Corp",
                Arrays.asList(22, 53, 80, 443, 5000, 8008, 8080, 8443)
        );
        d.setHostname(new DeviceInfo.PriorityValue(2, "living-room-nas.local"));
        d.setModel(new DeviceInfo.PriorityValue(2, "SuperNAS Pro 4000"));
        d.setOs(new DeviceInfo.PriorityValue(2, "Linux 6.1 LTS"));
        d.setTtl(64);
        d.addDetail("device_type", "NAS / Storage");
        d.addDetail("RDNS_FQDN", "nas.home.arpa");
        d.addDetail("NETBIOS_WORKGROUP", "WORKGROUP");
        d.addDetail("presentation_url", "http://" + ip + ":5000");
        d.addDetail("serial_number", "SN-1234567890");
        d.addDetail("mdns_services", "_http._tcp,_smb._tcp,_afpovertcp._tcp,_ssh._tcp");
        d.addDetail("ssdp_services", "urn:schemas-upnp-org:device:MediaServer:1");
        d.addDetail("LOCATION", "http://" + ip + ":5000/desc.xml");
        d.addDetail("ST", "upnp:rootdevice");
        d.addDetail("USN", "uuid:11111111-2222-3333-4444-555555555555::upnp:rootdevice");
        d.addDetail("SERVER", "Linux/6.1 UPnP/1.0 MiniDLNA/1.3");
        return d;
    }

    private static DeviceInfo buildShortDevice(String ip) {
        DeviceInfo d = new DeviceInfo(ip, null, null, Collections.emptyList());
        d.setTtl(64);
        return d;
    }
}
