package com.av19.netanalyzer.ui.devices;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.app.Activity;
import android.os.Looper;
import android.view.View;
import android.view.ViewGroup;

import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;
import androidx.recyclerview.widget.SimpleItemAnimator;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.data.DeviceInfo;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.shadows.ShadowLooper;

import java.util.Arrays;
import java.util.Collections;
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
