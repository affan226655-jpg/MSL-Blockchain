package labs.mythical.msl.wallet5;
import android.app.*;
import android.content.*;
import android.net.Uri;
import android.os.*;
import android.security.keystore.*;
import android.hardware.biometrics.*;
import android.view.*;
import android.webkit.*;
import android.util.Base64;
import java.security.*;

import java.security.interfaces.ECPublicKey;
import java.util.Arrays;
import java.nio.charset.StandardCharsets;
import org.json.*;
public class Main extends Activity {
 WebView web;
 static final String origin="https://wallet.msl.invalid/";
 static final int strong=BiometricManager.Authenticators.BIOMETRIC_STRONG;
 ValueCallback<Uri[]> picker;
 CancellationSignal cancel;
 PermissionRequest camera;
 long left=-1;
 boolean unlocking;
 protected void onStop(){super.onStop();left=SystemClock.elapsedRealtime();}
 protected void onStart(){
 super.onStart();
 if(unlocking||web==null||left>=0&&SystemClock.elapsedRealtime()-left<60000)return;
 if(!getSystemService(KeyguardManager.class).isDeviceSecure())return;
 unlocking=true;web.setVisibility(View.INVISIBLE);
 new BiometricPrompt.Builder(this).setTitle("Unlock MSL Pay")
 .setAllowedAuthenticators(strong|BiometricManager.Authenticators.DEVICE_CREDENTIAL).build()
 .authenticate(new CancellationSignal(),getMainExecutor(),new BiometricPrompt.AuthenticationCallback(){
 public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result){unlocking=false;web.setVisibility(View.VISIBLE);}
 public void onAuthenticationError(int code,CharSequence msg){finish();}
 });
 }
 boolean videoOnly(PermissionRequest r){
 return (origin+"index.html").equals(web.getUrl())&&origin.equals(r.getOrigin().toString())&&Arrays.equals(r.getResources(),new String[]{PermissionRequest.RESOURCE_VIDEO_CAPTURE});
 }
 public void onRequestPermissionsResult(int code,String[] names,int[] results){
 super.onRequestPermissionsResult(code,names,results);
 if(code!=72||camera==null)return;
 PermissionRequest r=camera;camera=null;
 if(results.length==1&&results[0]==android.content.pm.PackageManager.PERMISSION_GRANTED&&videoOnly(r))r.grant(r.getResources());
 else r.deny();
 }
 public void onBackPressed(){web.evaluateJavascript("window.back24 && window.back24()",v->{if(!"true".equals(v))moveTaskToBack(true);});}

 protected void onCreate(Bundle saved){
 super.onCreate(saved);
 if(Build.VERSION.SDK_INT>=31)getWindow().setHideOverlayWindows(true);
 web=new WebView(this);
 // Keep the WebView viewport itself inside system bars, including while scrolling.
 android.widget.FrameLayout frame=new android.widget.FrameLayout(this);
 frame.setBackgroundColor(0xff091424);
 frame.addView(web,new android.widget.FrameLayout.LayoutParams(-1,-1));
 getWindow().setDecorFitsSystemWindows(false);
 frame.setOnApplyWindowInsetsListener((v,insets)->{
 android.graphics.Insets i=insets.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout()|WindowInsets.Type.ime());
 v.setPadding(i.left,i.top,i.right,i.bottom);return WindowInsets.CONSUMED;
 });
 web.setFilterTouchesWhenObscured(true);web.setBackgroundColor(0xff091424);
 WebSettings settings=web.getSettings();settings.setJavaScriptEnabled(true);settings.setDomStorageEnabled(true);
 settings.setAllowFileAccess(false);settings.setAllowContentAccess(false);settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
 web.setWebViewClient(new WebViewClient(){
 public boolean shouldOverrideUrlLoading(WebView view,WebResourceRequest r){return true;}
 public WebResourceResponse shouldInterceptRequest(WebView view,WebResourceRequest r){
 String url=r.getUrl().toString();
 if(url.startsWith(origin)){
 String f=url.substring(origin.length());
 if(f.matches("wasm_exec[.]js|proof[.]wasm|shares[.]js|index[.]html|wallet[.]css|wallet[.]js|vendor[.]min[.]js"))try{
 return new WebResourceResponse(f.endsWith(".wasm")?"application/wasm":f.endsWith(".html")?"text/html":f.endsWith(".css")?"text/css":"application/javascript","UTF-8",getAssets().open(f));
 }catch(Exception e){}
 return new WebResourceResponse("text/plain","UTF-8",null);
 }
 if(r.isForMainFrame()||!"https".equals(r.getUrl().getScheme()))return new WebResourceResponse("text/plain","UTF-8",null);
 return null;
 }
 });
 web.setWebChromeClient(new WebChromeClient(){
 public void onPermissionRequest(PermissionRequest r){
 if(!videoOnly(r)||camera!=null){r.deny();return;}
 if(checkSelfPermission(android.Manifest.permission.CAMERA)==android.content.pm.PackageManager.PERMISSION_GRANTED){r.grant(r.getResources());return;}
 camera=r;requestPermissions(new String[]{android.Manifest.permission.CAMERA},72);
 }
 public void onPermissionRequestCanceled(PermissionRequest r){if(camera==r)camera=null;}
 public boolean onShowFileChooser(WebView view,ValueCallback<Uri[]> cb,FileChooserParams params){
 if(picker!=null)picker.onReceiveValue(null);picker=cb;
 Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("image/*");
 try{startActivityForResult(i,71);}catch(Exception e){picker.onReceiveValue(null);picker=null;}return true;
 }
 });
 web.addJavascriptInterface(new Bridge(),"MSL");setContentView(frame);frame.requestApplyInsets();web.loadUrl(origin+"index.html");
 }
 protected void onActivityResult(int code,int result,Intent data){
 super.onActivityResult(code,result,data);if(code==71&&picker!=null){
 Uri u=data==null?null:data.getData();
 picker.onReceiveValue(result==RESULT_OK&&u!=null&&"content".equals(u.getScheme())?new Uri[]{u}:null);picker=null;
 }}
 void reply(boolean ok,String text){
 if((origin+"index.html").equals(web.getUrl()))web.evaluateJavascript("window.deviceResult("+ok+","+JSONObject.quote(text)+")",null);
 }
 public class Bridge {
 @JavascriptInterface public void request(String data){runOnUiThread(()->{
 if(!(origin+"index.html").equals(web.getUrl()))return;
 try{handle(new JSONObject(data));}catch(Exception e){reply(false,"Hardware key unavailable. Check strong biometric enrollment.");}
 });}
 }
 void generate(String alias,boolean box)throws Exception{
 KeyPairGenerator kp=KeyPairGenerator.getInstance("EC","AndroidKeyStore");
 kp.initialize(DeviceSecurity.spec(alias,box));
 kp.generateKeyPair();
 }
 byte[] raw(byte[] sig)throws Exception{
 byte[] out=new byte[64];int off=2;
 for(int i=0;i<2;i++){
 if(sig[off++]!=2)throw new Exception();
 int len=sig[off++]&255;if(len<1||len>33)throw new Exception();
 int count=Math.min(len,32);System.arraycopy(sig,off+len-count,out,32*(i+1)-count,count);off+=len;
 }
 return out;
 }
 void handle(JSONObject obj)throws Exception{
 String id=obj.getString("key"),op=obj.getString("op"),msg=obj.getString("msg");
 if(!id.matches("[a-f0-9]{32}")||getSystemService(BiometricManager.class).canAuthenticate(strong)!=0)throw new Exception();
 String alias="MSL5-"+id;
 KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
 if(op.equals("new")){
 if(ks.containsAlias(alias))throw new Exception();
 try{generate(alias,getPackageManager().hasSystemFeature("android.hardware.strongbox_keystore"));}catch(StrongBoxUnavailableException ex){generate(alias,false);}
 }
 PrivateKey key=(PrivateKey)ks.getKey(alias,null);
 KeyInfo info=KeyFactory.getInstance("EC","AndroidKeyStore").getKeySpec(key,KeyInfo.class);
 if(!info.isInsideSecureHardware())throw new Exception();
 if(op.equals("new")){
 byte[] pub=((ECPublicKey)ks.getCertificate(alias).getPublicKey()).getEncoded();
 reply(true,Base64.encodeToString(Arrays.copyOfRange(pub,pub.length-65,pub.length),Base64.NO_WRAP));return;
 }
 if(op.equals("evidence")){
 JSONArray chain=new JSONArray();
 for(java.security.cert.Certificate c:ks.getCertificateChain(alias))chain.put(Base64.encodeToString(c.getEncoded(),Base64.NO_WRAP));
 reply(true,chain.toString());return;}
 if(!op.equals("sign")||msg.length()>768)throw new Exception();
 JSONArray data=new JSONArray(msg);
 String prompt=DeviceSecurity.review(data);
 Signature s=Signature.getInstance("SHA256withECDSA");s.initSign(key);
 cancel=new CancellationSignal();
 new BiometricPrompt.Builder(this).setTitle("Sign MSL test transfer").setDescription(prompt)
 .setAllowedAuthenticators(strong).setNegativeButton("Cancel",getMainExecutor(),(d,i)->reply(false,"Cancelled")).build()
 .authenticate(new BiometricPrompt.CryptoObject(s),cancel,getMainExecutor(),new BiometricPrompt.AuthenticationCallback(){
 public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result){
 try{Signature signer=result.getCryptoObject().getSignature();signer.update(msg.getBytes(StandardCharsets.UTF_8));reply(true,Base64.encodeToString(raw(signer.sign()),Base64.NO_WRAP));}
 catch(Exception e){reply(false,"Signing failed");}
 }
 public void onAuthenticationError(int code,CharSequence msg){reply(false,"Authentication failed");}
 });
 }
 protected void onDestroy(){if(cancel!=null)cancel.cancel();web.destroy();super.onDestroy();}
}
