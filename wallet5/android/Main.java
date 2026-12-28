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
 protected void onCreate(Bundle saved){
 super.onCreate(saved);
 getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
 if(Build.VERSION.SDK_INT>=31)getWindow().setHideOverlayWindows(true);
 web=new WebView(this);web.setFilterTouchesWhenObscured(true);web.setBackgroundColor(0xff091424);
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
 public boolean onShowFileChooser(WebView view,ValueCallback<Uri[]> cb,FileChooserParams params){
 if(picker!=null)picker.onReceiveValue(null);picker=cb;
 Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("image/*");
 try{startActivityForResult(i,71);}catch(Exception e){picker.onReceiveValue(null);picker=null;}return true;
 }
 });
 web.addJavascriptInterface(new Bridge(),"MSL");setContentView(web);web.loadUrl(origin+"index.html");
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
