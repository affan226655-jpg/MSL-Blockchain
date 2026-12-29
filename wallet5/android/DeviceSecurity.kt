package labs.mythical.msl.wallet5
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.spec.ECGenParameterSpec
import java.security.SecureRandom
import org.json.JSONArray

object DeviceSecurity {
 @JvmStatic fun spec(alias:String,box:Boolean):KeyGenParameterSpec =
  KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_SIGN)
   .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
   .setAttestationChallenge(SecureRandom().generateSeed(32))
   .setUserAuthenticationRequired(true)
   .setUserAuthenticationParameters(0,KeyProperties.AUTH_BIOMETRIC_STRONG)
   .setInvalidatedByBiometricEnrollment(true)
   .setDigests(KeyProperties.DIGEST_SHA256).setIsStrongBoxBacked(box).build()
 @JvmStatic fun review(data:JSONArray):String {
  if(data.length()==11){
   require(data.getString(0)=="MSL39" && data.getLong(1)==91938236L)
   require(data.getString(2).matches(Regex("[a-f0-9]{64}")))
   val dest=data.getString(4)
   require(dest.matches(Regex("p5[A-Za-z0-9_-]{43}")))
   val amount=data.getString(5).toBigDecimal().movePointLeft(8)
   val fee=data.getString(7).toBigDecimal().movePointLeft(8)
   val end=data.getLong(9)
   require(data.getLong(8)>0 && end>=data.getLong(8) && end-data.getLong(8) in 0L..99L && data.getString(7)==data.getString(10))
   return "Send $amount MSL to $dest · fee $fee MSL · through block $end"
  }
  if(data.length()==16){
   require(data.getString(0)=="MSL22" && data.getString(1).matches(Regex("[a-f0-9]{64}")))
   val action=data.getString(2)
   require(action in listOf("pay","notice","register","request","invoice","schedule","cancel","accept","hold","release","india-uae","freeze","unfreeze","enroll","recover","abort","rotate"))
   val dest=data.getString(4)
   require(dest.matches(Regex("p5[A-Za-z0-9_-]{43}")))
   val amount=data.getString(5).toBigDecimal().movePointLeft(8)
   val fee=data.getString(6).toBigDecimal().movePointLeft(8)
   val detail=when(action){
    "enroll" -> " Guardian "+data.getString(10)+" Backup "+data.getString(11)
    "schedule" -> " Count "+data.getLong(15)+" every "+data.getLong(14)+"s"
    else -> ""
   }
   return "$action $amount MSL to $dest · fee $fee MSL$detail"
  }
  require(data.length()==6 || data.length()==8)
  val offset=if(data.length()==6) 0 else 1
  val action=if(offset==0) "Send" else data.getString(0)
  require(action in listOf("Send","MSL6/enroll","MSL6/approve","MSL6/release"))
  val to=data.getString(offset+2)
  require(to.matches(Regex("p5[A-Za-z0-9_-]{43}")))
  val amount=data.getString(offset+3).toBigDecimal().movePointLeft(8)
  val detail=if(action=="MSL6/enroll") " permanently with "+data.getString(7) else ""
  return "$action $amount MSL to $to$detail"
 }
}
