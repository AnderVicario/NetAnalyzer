package com.av19.netanalyzer.billing;

import android.app.Activity;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;

import com.android.billingclient.api.AcknowledgePurchaseParams;
import com.android.billingclient.api.BillingClient;
import com.android.billingclient.api.BillingClientStateListener;
import com.android.billingclient.api.BillingFlowParams;
import com.android.billingclient.api.BillingResult;
import com.android.billingclient.api.PendingPurchasesParams;
import com.android.billingclient.api.ProductDetails;
import com.android.billingclient.api.Purchase;
import com.android.billingclient.api.PurchasesUpdatedListener;
import com.android.billingclient.api.QueryProductDetailsParams;
import com.android.billingclient.api.QueryPurchasesParams;

import java.lang.ref.WeakReference;
import java.util.Collections;
import java.util.List;

public final class BillingManager implements PurchasesUpdatedListener {

    private static final String TAG = "BillingManager";
    private static final long RECONNECT_DELAY_MS = 3_000L;
    private static final int MAX_RECONNECT_ATTEMPTS = 3;

    public enum EventType {
        PURCHASE_SUCCESS,
        PURCHASE_PENDING,
        RESTORE_SUCCESS,
        RESTORE_EMPTY,
        ALREADY_OWNED,
        USER_CANCELED,
        BILLING_UNAVAILABLE,
        ERROR
    }

    public interface PurchaseEventListener {
        void onPurchaseEvent(@NonNull EventType eventType, @Nullable String debugMessage);
    }

    private static volatile BillingManager instance;

    private final ProManager proManager;
    private final BillingClient billingClient;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final MutableLiveData<String> formattedPriceLiveData = new MutableLiveData<>(ProManager.FALLBACK_PRICE);
    private final MutableLiveData<Boolean> isProcessingLiveData = new MutableLiveData<>(false);

    @Nullable
    private volatile ProductDetails proProductDetails;
    @Nullable
    private PurchaseEventListener eventListener;
    @Nullable
    private WeakReference<Activity> pendingPurchaseActivity;
    private boolean pendingUserRestore = false;
    private boolean isConnecting = false;
    private int reconnectAttempts = 0;

    private BillingManager(@NonNull Context context) {
        Context appContext = context.getApplicationContext();
        this.proManager = ProManager.getInstance(appContext);
        this.billingClient = BillingClient.newBuilder(appContext)
                .setListener(this)
                .enablePendingPurchases(
                        PendingPurchasesParams.newBuilder()
                                .enableOneTimeProducts()
                                .build()
                )
                .build();
    }

    @NonNull
    public static BillingManager getInstance(@NonNull Context context) {
        if (instance == null) {
            synchronized (BillingManager.class) {
                if (instance == null) {
                    instance = new BillingManager(context);
                }
            }
        }
        return instance;
    }

    @NonNull
    public LiveData<String> getFormattedPrice() {
        return formattedPriceLiveData;
    }

    @NonNull
    public LiveData<Boolean> getIsProcessing() {
        return isProcessingLiveData;
    }

    public void setPurchaseEventListener(@Nullable PurchaseEventListener listener) {
        this.eventListener = listener;
    }

    public void startConnection() {
        if (billingClient.isReady() || isConnecting) {
            return;
        }
        isConnecting = true;
        try {
            billingClient.startConnection(new BillingClientStateListener() {
                @Override
                public void onBillingSetupFinished(@NonNull BillingResult billingResult) {
                    isConnecting = false;
                    if (billingResult.getResponseCode() == BillingClient.BillingResponseCode.OK) {
                        reconnectAttempts = 0;
                        queryProductDetails();
                        queryExistingPurchases(pendingUserRestore);
                        pendingUserRestore = false;
                    } else {
                        Log.w(TAG, "Billing setup failed: " + billingResult.getResponseCode()
                                + " " + billingResult.getDebugMessage());
                        handlePendingFailure(billingResult.getDebugMessage());
                    }
                }

                @Override
                public void onBillingServiceDisconnected() {
                    isConnecting = false;
                    Log.w(TAG, "Billing service disconnected");
                    scheduleReconnect();
                }
            });
        } catch (Exception e) {
            isConnecting = false;
            Log.e(TAG, "Failed to start billing connection", e);
            handlePendingFailure(e.getMessage());
        }
    }

    public void refreshPurchases() {
        if (billingClient.isReady()) {
            queryExistingPurchases(false);
            if (proProductDetails == null) {
                queryProductDetails();
            }
        } else {
            startConnection();
        }
    }

    public void restorePurchases() {
        setProcessing(true);
        if (!billingClient.isReady()) {
            pendingUserRestore = true;
            startConnection();
            return;
        }
        queryExistingPurchases(true);
    }

    public void launchPurchaseFlow(@NonNull Activity activity) {
        if (proManager.isPlayPurchaseActive() || proManager.isPro()) {
            emitEvent(EventType.ALREADY_OWNED, null);
            return;
        }

        setProcessing(true);
        if (!billingClient.isReady()) {
            pendingPurchaseActivity = new WeakReference<>(activity);
            startConnection();
            return;
        }

        ProductDetails details = proProductDetails;
        if (details == null) {
            pendingPurchaseActivity = new WeakReference<>(activity);
            queryProductDetails();
            return;
        }

        startBillingFlow(activity, details);
    }

    private void startBillingFlow(@NonNull Activity activity, @NonNull ProductDetails details) {
        if (activity.isFinishing() || activity.isDestroyed()) {
            setProcessing(false);
            return;
        }
        BillingFlowParams.ProductDetailsParams productDetailsParams =
                BillingFlowParams.ProductDetailsParams.newBuilder()
                        .setProductDetails(details)
                        .build();

        BillingFlowParams billingFlowParams = BillingFlowParams.newBuilder()
                .setProductDetailsParamsList(Collections.singletonList(productDetailsParams))
                .build();

        mainHandler.post(() -> {
            BillingResult result = billingClient.launchBillingFlow(activity, billingFlowParams);
            if (result.getResponseCode() != BillingClient.BillingResponseCode.OK) {
                setProcessing(false);
                if (result.getResponseCode() == BillingClient.BillingResponseCode.ITEM_ALREADY_OWNED) {
                    queryExistingPurchases(true);
                } else {
                    emitEvent(EventType.ERROR, result.getDebugMessage());
                }
            }
        });
    }

    private void queryProductDetails() {
        QueryProductDetailsParams.Product product = QueryProductDetailsParams.Product.newBuilder()
                .setProductId(ProManager.PRODUCT_ID_PRO)
                .setProductType(BillingClient.ProductType.INAPP)
                .build();

        QueryProductDetailsParams params = QueryProductDetailsParams.newBuilder()
                .setProductList(Collections.singletonList(product))
                .build();

        billingClient.queryProductDetailsAsync(params, (billingResult, productDetailsList) -> {
            if (billingResult.getResponseCode() == BillingClient.BillingResponseCode.OK
                    && productDetailsList != null
                    && !productDetailsList.isEmpty()) {
                ProductDetails details = productDetailsList.get(0);
                proProductDetails = details;
                ProductDetails.OneTimePurchaseOfferDetails offer = details.getOneTimePurchaseOfferDetails();
                if (offer != null && !offer.getFormattedPrice().isEmpty()) {
                    formattedPriceLiveData.postValue(offer.getFormattedPrice());
                }
                Activity activity = consumePendingActivity();
                if (activity != null) {
                    startBillingFlow(activity, details);
                }
            } else {
                Log.w(TAG, "Product details query failed: " + billingResult.getResponseCode()
                        + " " + billingResult.getDebugMessage());
                Activity activity = consumePendingActivity();
                if (activity != null) {
                    setProcessing(false);
                    emitEvent(EventType.BILLING_UNAVAILABLE, billingResult.getDebugMessage());
                }
            }
        });
    }

    private void queryExistingPurchases(boolean userTriggeredRestore) {
        QueryPurchasesParams params = QueryPurchasesParams.newBuilder()
                .setProductType(BillingClient.ProductType.INAPP)
                .build();

        billingClient.queryPurchasesAsync(params, (billingResult, purchases) -> {
            if (billingResult.getResponseCode() != BillingClient.BillingResponseCode.OK) {
                Log.w(TAG, "Query purchases failed: " + billingResult.getResponseCode()
                        + " " + billingResult.getDebugMessage());
                if (userTriggeredRestore) {
                    setProcessing(false);
                    emitEvent(EventType.BILLING_UNAVAILABLE, billingResult.getDebugMessage());
                }
                return;
            }

            boolean foundPurchased = false;
            boolean foundPending = false;
            if (purchases != null) {
                for (Purchase purchase : purchases) {
                    if (!purchase.getProducts().contains(ProManager.PRODUCT_ID_PRO)) {
                        continue;
                    }
                    if (purchase.getPurchaseState() == Purchase.PurchaseState.PURCHASED) {
                        foundPurchased = true;
                        acknowledgeIfNeeded(purchase);
                    } else if (purchase.getPurchaseState() == Purchase.PurchaseState.PENDING) {
                        foundPending = true;
                    }
                }
            }

            // Only clear offline cache when Google Play explicitly returned OK with no active purchase.
            proManager.setPlayPurchaseActive(foundPurchased);

            if (userTriggeredRestore) {
                setProcessing(false);
                if (foundPurchased) {
                    emitEvent(EventType.RESTORE_SUCCESS, null);
                } else if (foundPending) {
                    emitEvent(EventType.PURCHASE_PENDING, null);
                } else {
                    emitEvent(EventType.RESTORE_EMPTY, null);
                }
            }
        });
    }

    @Override
    public void onPurchasesUpdated(@NonNull BillingResult billingResult, @Nullable List<Purchase> purchases) {
        int code = billingResult.getResponseCode();
        if (code == BillingClient.BillingResponseCode.OK && purchases != null) {
            boolean anyPurchased = false;
            boolean anyPending = false;
            for (Purchase purchase : purchases) {
                if (!purchase.getProducts().contains(ProManager.PRODUCT_ID_PRO)) {
                    continue;
                }
                if (purchase.getPurchaseState() == Purchase.PurchaseState.PURCHASED) {
                    anyPurchased = true;
                    proManager.setPlayPurchaseActive(true);
                    acknowledgeIfNeeded(purchase);
                } else if (purchase.getPurchaseState() == Purchase.PurchaseState.PENDING) {
                    anyPending = true;
                }
            }
            setProcessing(false);
            if (anyPurchased) {
                emitEvent(EventType.PURCHASE_SUCCESS, null);
            } else if (anyPending) {
                emitEvent(EventType.PURCHASE_PENDING, null);
            }
        } else if (code == BillingClient.BillingResponseCode.USER_CANCELED) {
            setProcessing(false);
            emitEvent(EventType.USER_CANCELED, null);
        } else if (code == BillingClient.BillingResponseCode.ITEM_ALREADY_OWNED) {
            queryExistingPurchases(true);
        } else {
            setProcessing(false);
            emitEvent(EventType.ERROR, billingResult.getDebugMessage());
        }
    }

    private void acknowledgeIfNeeded(@NonNull Purchase purchase) {
        if (purchase.isAcknowledged()) {
            return;
        }
        AcknowledgePurchaseParams params = AcknowledgePurchaseParams.newBuilder()
                .setPurchaseToken(purchase.getPurchaseToken())
                .build();
        billingClient.acknowledgePurchase(params, billingResult -> {
            if (billingResult.getResponseCode() != BillingClient.BillingResponseCode.OK) {
                Log.w(TAG, "Acknowledge failed: " + billingResult.getResponseCode()
                        + " " + billingResult.getDebugMessage());
            }
        });
    }

    private void scheduleReconnect() {
        if (reconnectAttempts >= MAX_RECONNECT_ATTEMPTS) {
            return;
        }
        reconnectAttempts++;
        mainHandler.postDelayed(this::startConnection, RECONNECT_DELAY_MS * reconnectAttempts);
    }

    private void handlePendingFailure(@Nullable String debugMessage) {
        boolean hadPending = consumePendingActivity() != null || pendingUserRestore;
        pendingUserRestore = false;
        if (hadPending) {
            setProcessing(false);
            emitEvent(EventType.BILLING_UNAVAILABLE, debugMessage);
        }
    }

    @Nullable
    private Activity consumePendingActivity() {
        WeakReference<Activity> ref = pendingPurchaseActivity;
        pendingPurchaseActivity = null;
        return ref != null ? ref.get() : null;
    }

    private void setProcessing(boolean processing) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            isProcessingLiveData.setValue(processing);
        } else {
            isProcessingLiveData.postValue(processing);
        }
    }

    private void emitEvent(@NonNull EventType eventType, @Nullable String debugMessage) {
        mainHandler.post(() -> {
            PurchaseEventListener listener = eventListener;
            if (listener != null) {
                listener.onPurchaseEvent(eventType, debugMessage);
            }
        });
    }
}
