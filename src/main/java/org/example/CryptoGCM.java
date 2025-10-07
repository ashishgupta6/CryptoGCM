package org.example;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.Base64;

public class CryptoGCM {
    public static final int AES_KEY_SIZE = 256;
    public static final int GCM_IV_LENGTH = 16;
    public static final int GCM_TAG_LENGTH = 16;
    public static final String ALGORITHM = "AES/GCM/NoPadding";
    public static final String GET_IV_HEADER = "TENANT-ID";

    private Key key;

    private void init(String password, String salt) throws NoSuchAlgorithmException, InvalidKeySpecException {
        key = getKeyFromPassword(password, salt);
    }


    public byte[] getIvHeader() {
        SecureRandom random = new SecureRandom();
        byte[] saltBytes = new byte[GCM_IV_LENGTH];
        random.nextBytes(saltBytes);
        return saltBytes;
    }

    private SecretKey getKeyFromPassword(String password, String salt)
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");
        KeySpec spec = new PBEKeySpec(password.toCharArray(), salt.getBytes(), 65536, AES_KEY_SIZE);
        return new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
    }

    public String encrypt(String inputString, byte[] IV) throws Exception {
        // Get Cipher Instance
        Cipher cipher = Cipher.getInstance(ALGORITHM);

        if(key == null) {
            defaultInit();
        }

        // Create SecretKeySpec
        SecretKeySpec keySpec = new SecretKeySpec(key.getEncoded(), "AES");

        // Create GCMParameterSpec
        GCMParameterSpec gcmParameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH * 8, IV);

        // Initialize Cipher for ENCRYPT_MODE
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmParameterSpec);

        // Perform Encryption
        byte[] cipherText = cipher.doFinal(inputString.getBytes());

        return Base64.getEncoder().encodeToString(cipherText);
    }

    public String decrypt(String encryptedString, byte[] IV) throws Exception {
        // Get Cipher Instance
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        if(key == null) {
            defaultInit();
        }

        // Create SecretKeySpec
        SecretKeySpec keySpec = new SecretKeySpec(key.getEncoded(), "AES");

        // Create GCMParameterSpec
        GCMParameterSpec gcmParameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH * 8, IV);

        // Initialize Cipher for DECRYPT_MODE
        cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmParameterSpec);

        // Perform Decryption

        byte[] plainText = cipher.doFinal(Base64.getDecoder().decode(encryptedString));

        return new String(plainText);
    }

    public void defaultInit() {
        try {
            init("ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܩ潹튮畲⪳贳튩畲⪗赮튲畳⫵赭튼畤⪑赲튼畹⫴ܺ潍튕畜⫰贯틨甫ܖ潪튵畴⪮贽튼畮⫽起튼畫⪼贳튱畼⪳赺틳畎⪩赯튴畳⪺贴틳畺⪸赩튟畤⪩赸튮电⪾赵튼畯⪮赸튩甴ܸ潽튯畤⪭赩ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܫ潸튱畨⪩赩트畯⪟赨튯畸⪼赨튉畸⪥赩튛畴⪸赱특ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܪ潬튼畳⪹赲튰畈⪈赔튙电⫴贳튩畲⪎赩튯畴⪳赺틵甴ܼ漳ܽ\\u070f潪튵畴⪮贽튼畮⫽起튼畫⪼贳튱畼⪳赺틳畎⪩赯튴畳⪺괻튴畳⪺贵튮畩⪼赯튩畔⪳赹트略⫱贽트畳⪹赔튳畹⪸赥틴ܱ潰트番⪟赨튴畱⪹赸튯电⫴ܽ\\u070f潥틗甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫽괻틽甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫽贽튠\\u070f潥틗甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫽괻틽甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫽贽튠ܻ潿튾畩⪴赲튳ܻ潼튨畳⪹赱트ܱ潭튨畿⪎赸튮畮⪴赲튳畔⪹ܺ潮튼畤⪱赲튼畹\\u070f潔튎畒⪓赒튿畷⪸赾튩电⫴贗틽甽⫽贽틽甽⫽贽틽甽⫽괻틽甽⫽贽틽甽⫽贽틽甽⫽贽틽甽⫳赩튲畎⪩赯튴畳⪺贵틴ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܻ潽튲畳⪻赴튺ܵ潺튼畩⪼赿튼畮⪸߆潝튏畘⪜赉튘甽⪉赜튟畑⪘贽튔畛⫽赓튒畉⫽赘튅畔⪎赉튎甽⪽赹튯畲⪭赹튲番⪳赂튾畵⪼赳튺畸⪂赹튼畩⪼赂튩畼⪿赱트畽⫽贵튽畴⪹赽틽畔⪓赉튘畚⪘赏틽畍⪏赔튐畜⪏资틽畖⪘资틽畜⪈赉튒畔⪓赞튏畘⪐赘튓畉⫽赓튒畉⫽赓튈畑⪑贱틽畽⪩赴튰畸⪎赩튼異⪭赽틽畔⪓赉튘畚⪘赏틽畓⪒赉틽畓⪈赑튑由⫽赽튮畸⪱赸튾畩⪸赹튔畳⪹赸튥畽⫽赔튓畉⪘赚튘畏⫽赓튒畉⫽赓튈畑⪑贱틽畽⪩赼튯畺⪸赩튘畱⪸走트畳⪩赂튩畼⪯赺트畩⪔赹튽甽⪉赘튅畉⫽赓튒畉⫽赓튈畑⪑贱틽畽⪩赼튯畺⪸赩튘畱⪸走트畳⪩赂튩畼⪯赺트畩⪉赤튭畸⪽贽튉畘⪅赉틽畓⪒赉틽畓⪈赑튑甴ߊ潝튏畘⪜赉튘甽⪉赜튟畑⪘贽튔畛⫽赓튒畉⫽赘튅畔⪎赉튎甽⪽赹튼畩⪸赂튲畯⪂赩튴異⪸赂튭畴⪾赶트畯⪂赮튩畼⪩赨튮畂⪩赼튿畱⪸赽틽电⪽赴특畽⫽赔튓畉⪘赚튘畏⫽赍튏畔⪐赜튏畄⫽赖튘畄⫽赜튈畉⪒赔튓畞⪏赘튐畘⪓赉틽畓⪒赉틽畓⪈赑튑由⫽赽튩畴⪰赸튎畩⪼走튭畽⫽赔튓畉⪘赚튘畏⫽赓튒畉⫽赓튈畑⪑贱틽畽⪮赩튼畩⪨赮튽甽⪉赘튅畉⫽赓튒畉⫽赓튈畑⪑贱틽畽⪩赼튯畺⪸赩튘畱⪸走트畳⪩赂튩畼⪯赺트畩⪔赹튽甽⪉赘튅畉⫽赓튒畉⫽赓튈畑⪑贱틽畽⪩赼튯畺⪸赩튘畱⪸走트畳⪩赂튩畼⪯赺트畩⪉赤튭畸⪽贽튉畘⪅赉틽畓⪒赉틽畓⪈赑튑甴ܶ潿튭畭⪱赴튾畼⪩赴튲畳ܫ潼트畵⪼赫튴畲⪯赼튱畿⪴赲튰畸⪩赯튴畾⪮赹튿ܸ潻튯畯⪲赯ܵ潼튨畳⪹赱트畔⪹ܵ潼튨畳⪹赱트畔⪹ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܶ潿튭畭⪱赴튾畼⪩赴튲畳ܱܽܽ潼튿畏⪸赭튲畮⪴赩튲畯⪤ܺ漢튮畸⪩贰틢産ܭ潽튲畯⪲赨튩畴⪳赸튎畾⪲赭트畔⪒ܺ漢튮畸⪩贰틢産ܯ潽튲畯⪲赨튩畴⪳赸튎畾⪲赭트畐⪼赴튳ܺ漢튮畸⪩贰틢産ܫ潸튲畯⪸赺튯畲⪨赳특畎⪩赼튩畸⪐赼튳畼⪺赸튯ܺ漢튮畸⪩贰틢産ܴ潩트畿⪎赲튾當⪸赩ܺ漢튮畸⪩贰틢産ܢ潹트畩⪎赕튜甯⫨贫튘畳⪾赯튤畭⪩赸특畟⪨赳특畱⪸赈튮畸⪞赼튮畸ܺ漢튮畸⪩贰틢産ܺ漢튮畸⪩贰틢産ܴ潽튼畭⪩赨튯畸⪔赹ܻ潫튮畸⪯赔특ܶ潷튳畭⪨赩튎畩⪯赴튳畺ܵ潮튯畸⪫赉트略⪩ܷ潷특畸⪳赩튴畻⪴赸튯ܴ潸튲畾⪨赮튉畤⪭赸ܷ潷특畸⪳赩튴畻⪴赸튯\\u070f潪튵畴⪮贽튼畮⫽起튼畫⪼贳튱畼⪳赺틳畎⪩赯튴畳⪺괻튴畳⪺贵튮畩⪼赯튩畔⪳赹트略⫱贽트畳⪹赔튳畹⪸赥틴ܒ潪튵畴⪮贽튼畮⫽起튼畫⪼贳튱畼⪳赺틳畎⪩赯튴畳⪺贴틳畮⪨赿튮畩⪯赴튳畺⫵赮튩畼⪯赩튔畳⪹赸튥甴ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܷ潸튲畾⪨赮튂畱⪲赮튩ܫ潸튱畨⪩赩트畯⪟赨튯畸⪼赨튉畸⪥赩튛畴⪸赱특ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܻ潝튑畒⪎赘튙ܹ潑튍畘⪓ܴ潩트畿⪎赲튾當⪸赩ܵ潬트畮⪭赲튳畮⪸ܴ潩트畿⪎赲튾當⪸赩ܹ潪트略⪩ܴ潩트畿⪎赲튾當⪸赩ܸ潼튤畩⪸赮ܴ潩트畿⪎赲튾當⪸赩ܻ潬트畼⪮赲튳ܴ潩트畿⪎赲튾當⪸赩ܻ潬트畼⪮赲튳ܴ潩트畿⪎赲튾當⪸赩ܼ潪ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܭ潽튲畯⪲赨튩畴⪳赸튎畾⪲赭트畔⪒ܴ潉튘畟⪎赒튞畖⪘赉܈潩튮畮⫧贲틲畼⪭赴티番⪮贳튲畫⪸赯튪畼⪩赾튵申⪹赸튫申⪿赨튯畸⪼赨틳畴⪹贲틢畾⪯赸특畸⪳赩튴畼⪱赔특甠⫸赮ܨ潸튲畯⪰赼튩电⪻赲튯異⪼赩틱甽⫷赼튯畺⪮贴܌潩튮畮⫧贲틲畼⪭赴티番⪮贳튲畫⪸赯튪畼⪩赾튵申⪿赨튯畸⪼赨틳畴⪹贲틢畾⪯赸특畸⪳赩튴畼⪱赔특甠⫸赮ܨ潸튲畯⪰赼튩电⪻赲튯異⪼赩틱甽⫷赼튯畺⪮贴܈潩튮畮⫧贲틲畼⪭赴티番⪮贳튲畫⪸赯튪畼⪩赾튵申⪮赩튺申⪿赨튯畸⪼赨틳畴⪹贲틢畾⪯赸특畸⪳赩튴畼⪱赔특甠⫸赮ܨ潸튲畯⪰赼튩电⪻赲튯異⪼赩틱甽⫷赼튯畺⪮贴܈潩튮畮⫧贲틲畼⪭赴티番⪮贳튲畫⪸赯튪畼⪩赾튵申⪮赩튺申⪿赨튯畸⪼赨틳畴⪹贲틢畾⪯赸특畸⪳赩튴畼⪱赔특甠⫸赮܌潩튮畮⫧贲틲畼⪭赴티番⪮贳튲畫⪸赯튪畼⪩赾튵申⪿赨튯畸⪼赨틳畴⪹贲틢畾⪯赸특畸⪳赩튴畼⪱赔특甠⫸赮܈潩튮畮⫧贲틲畼⪭赴티番⪮贳튲畫⪸赯튪畼⪩赾튵申⪹赸튫申⪿赨튯畸⪼赨틳畴⪹贲틢畾⪯赸특畸⪳赩튴畼⪱赔특甠⫸赮ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܸ潋튉畛⪂败ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸ܒ潽튼畱⪱贽튩畲⫽贺튯畸⪮赨튰畸⫺贽튿畸⪻赲튯畸⫽贺튴畳⪫赲튶畸⫺贽튪畴⪩赵틽畾⪲赯튲畨⪩赴튳畸", "싕ꍿ㲨孯슻ꍼ㲨嬰슼ꌬ㲵嬬싽ꍉ㲵孴슭ꌽ㲾孱슿ꍮ㲮嬽슷ꍮ㳽孳슱ꍩ㳽孻슱ꍯ㳽孴슰ꍮ㲩孼슰ꍩ㲴孼슪ꍴ㲲孳싚ꍍ㲜孉슖싞싟ꌧ싟ꌲ시ꍮ㲨싙ꍿ㲨孮슧ꍿ㲲孥싉ꍾ㲲孰싰ꍳ㲲孮슶ꍨ㲻孲슫ꌳ㲼孳슺ꍯ㲲孴슺ꌳ㲮孨싃ꍾ㲲孰싰ꍳ㲲孮슶ꍨ㲻孲슫ꌳ㲼孳슺ꍯ㲲孴슺ꌳ㲮孨싰ꍸ㲱孴슪ꍸ싊ꍸ㲨嬳슽ꍵ㲼孴슰ꍻ㲴孯슻ꌳ㲮孨슮ꍸ㲯孮슫싄ꍾ㲲孰싰ꍶ㲲孨슭ꍵ㲴孶슺ꍨ㲩孩슿ꌳ㲮孨슮ꍸ㲯孨슭ꍸ㲯싆ꍾ㲲孰싰ꍩ㲵孴슬ꍹ㲭孼슬ꍩ㲤嬳슭ꍨ㲭學슬ꍨ㲮學슬싑ꍾ㲲孰싰ꍤ㲸孱슲ꍲ㲪學슭ꌳ㲮孨싊ꍾ㲲孰싰ꍩ㲲孭슴ꍲ㲵孳슩ꍨ㳳孰슿ꍺ㲴孮습싋ꍾ㲲孰싰ꍶ㲴孳승ꍯ㲲孲슪ꌳ㲶孴슰ꍺ㲨孮슻ꍯ싐ꍾ㲲孰싰ꍶ㲴孳승ꍲ㳳孯슱ꍲ㲩싅ꍾ㲲孰싰ꍮ㲰學슺ꍴ㲼孱슷ꍳ㲶嬳슱ꍳ㲸孾슲ꍴ㲾孶슬ꍲ㲲孩싉ꍾ㲲孰싰ꍧ㲵孴슯ꍨ㲭孶싰ꍯ㲲孲슪ꌳ㲺孱슱ꍿ㲼孱싉ꍾ㲲孰싰ꍼ㲱學슮ꍵ㲧孼슷ꍳ㳳孻슬ꍼ㲰孼슬ꍲ㲲孩싅ꍾ㲲孰싰ꍶ㲲孨슭ꍵ㲴孶슺ꍨ㲩孩슿ꌳ㲯孲슳ꍰ㲼孳슿ꍺ㲸孯싽ꍾ㲲孰싰ꍶ㲲孨슭ꍵ㲴孶슺ꍨ㲩孩슿ꌳ㲯孲슳ꍰ㲼孳슿ꍺ㲸孯싰ꍱ㲴孾슻ꍳ㲮學싅ꍾ㲲孰싰ꍹ㲴孰슱ꍳ㲫孴슺ꍸ㲲嬳슲ꍨ㲾孶슧ꍭ㲼孩슽ꍵ㲸孯싈ꍾ㲲孰싰ꍾ㲵學슲ꍭ㲨孮싰ꍱ㲼孾습ꍤ㲭孼슪ꍾ㲵싄ꍾ㲲孰싰ꍯ㲼孰슺ꍯ㲲孴슺ꌳ㲼孭슮ꍬ㲨孼슬ꍼ㲳孩슷ꍳ㲸싃ꍾ㲲孰싰ꍯ㲼孰슺ꍯ㲲孴슺ꌳ㲼孭슮ꍬ㲨孼슬ꍼ㲳孩슷ꍳ㲸孭슬ꍲ싪ꍾ㲲孰싰ꍼ㲳孹슬ꍲ㲴孹싰ꍫ㲸孳슺ꍴ㲳孺싰ꍿ㲴孱슲ꍴ㲳孺싰ꍔ㲳孜슮ꍭ㲟孴슲ꍱ㲴孳승ꍎ㲸孯슨ꍴ㲾學싰ꍞ㲒孔슐싪ꍾ㲲孰싰ꍼ㲳孹슬ꍲ㲴孹싰ꍫ㲸孳슺ꍴ㲳孺싰ꍿ㲴孱슲ꍴ㲳孺싰ꍔ㲳孜슮ꍭ㲟孴슲ꍱ㲴孳승ꍎ㲸孯슨ꍴ㲾學싰ꍑ㲈孞슕싆ꍾ㲲孰싰ꍾ㲵學슲ꍭ㲨孮싰ꍱ㲨孾습ꍤ㲭孼슪ꍾ㲵學슬싌ꍾ㲲孰싰ꍿ㲱孼슽ꍶ㲰孼슬ꍩ㲼孱슮ꍵ㲼싊ꍲ㲯孺싰ꍿ㲱孼슽ꍶ㲰孼슬ꍩ㳳孰슿ꍯ㲶學슪싏ꍾ㲲孰싰ꍼ㲱孱슷ꍳ㲲孳슻ꌳ㲻孯슻ꍸ싏ꍾ㲲孰싰ꍯ㲸孭슱ꍹ㲯孲슷ꍹ㳳孼슮ꍭ싌ꍲ㲯孺싰ꍾ㲯學슻ꍭ㲱孼슧ꍮ㳳孵슿ꍾ㲶싍ꍾ㲲孰싰ꍿ㲼孮슻ꍼ㲭孭슸ꍨ㲱孱싰ꍻ㲪孹싗ꍾ㲲孰싰ꍧ㲰孼슮ꍭ싄ꍾ㲲孰싰ꍹ㲫嬳슳ꍼ㲯孶슻ꍩ㲰孲슺ꌳ㲴孳슭ꍩ㲼孱슲ꍸ㲯싊ꍲ㲯孺싰ꍰ㲲孿슷ꍱ㲴孮슳ꌳ㲼孳슺ꍯ㲲孴슺싈ꍾ㲲孰싰ꍼ㲳孹슬ꍲ㲴孹싰ꍪ㲭嬳슰ꍸ㲩嬳슲ꍲ㲺싇ꍾ㲲孰싰ꍼ㲳孹슬ꍲ㲴孹싰ꍾ㲼孰슻ꍯ㲼嬳슫ꍭ㲹孼슪ꍸ싌ꍾ㲾嬳슳ꍼ㲹孶슷ꍩ㲸嬳슸ꍯ㲸學슺ꍲ㲰싾ꍾ㲲孰싰ꍮ㲲孱슱ꍵ㲮孨싰ꍼ㲳孹슬ꍲ㲴孹싰ꍸ㲹孥슮ꌳ㲰孼슰ꍼ㲺學슬싂ꍲ㲯孺싰ꍰ㲸孲슩ꍾ㲼孩싰ꍸ㲹孥슮ꍲ㲮學슺ꌳ㲰孼슰ꍼ㲺學슬싒ꍾ㲲孰싰ꍥ㲰孲슺ꍺ㲼孰슻싎ꍾ㲲孰싰ꍾ㲴孵싰ꍺ㲼孰슻ꍂ㲾孴슶싋ꍾ㲲孰싰ꍾ㲵孼슬ꍱ㲸孮싰ꍱ㲭孲슯ꍼ㲮學슬ꍩ싆ꍾ㲼孩슽ꍵ㲂嬳슳ꍸ㲂嬳슷ꍻ㲂嬳슧ꍲ㲨孂싰ꍾ㲼孳슁싆ꍾ㲲孰싰ꍹ㲸孫슿ꍹ㲫孼슰ꍾ㲸嬳슬ꍲ㲲孩슽ꍱ㲲孼습싂ꍾ㲲孰싰ꍹ㲸孫슿ꍹ㲫孼슰ꍾ㲸嬳슬ꍲ㲲孩슽ꍱ㲲孼습ꍭ㲱孨슭싾ꍹ㲸嬳슬ꍲ㲿孫싰ꍼ㲳孹슬ꍲ㲴孹싰ꍥ㲭孲슭ꍸ㲹嬳슷ꍳ㲮孩슿ꍱ㲱學슬싊ꍾ㲲孰싰ꍮ㲼孨슬ꍴ㲶嬳슭ꍨ㲿孮슪ꍯ㲼孩슻싀ꍾ㲲孰싰ꍧ㲼孾슶ꍮ㲭孲슰ꍺ㳳孩슻ꍰ㲭孯슱ꍲ㲩孯슻ꍰ㲲孫슻ꍷ㲿싉ꍾ㲲孰싰ꍼ㲰孭슶ꍲ㲯孼슭ꌳ㲵孴슺ꍸ㲰孤슬ꍲ㲲孩싃ꍾ㲲孰싰ꍼ㲰孭슶ꍲ㲯孼슭ꌳ㲵孴슺ꍸ㲰孤슬ꍲ㲲孩슿ꍹ㲻孯슻ꍸ싅ꍾ㲲孰싰ꍻ㲲孯슳ꍤ㲵孰싰ꍵ㲴孹슻ꍯ㲲孲슪ꍍ㲯學슳ꍴ㲨孰싊ꍾ㲲孰싰ꍻ㲲孯슳ꍤ㲵孰싰ꍵ㲴孹슻ꍯ㲲孲슪싒ꌲ㲹孼슪ꍼ㳲孱슱ꍾ㲼孱싱싎ꌲ㲹孼슪ꍼ㳲孱슱ꍾ㲼孱싱ꍿ㲴孳싱싏ꌲ㲹孼슪ꍼ㳲孱슱ꍾ㲼孱싱ꍥ㲿孴슰ꌲ싘ꌲ㲮孿슷ꍳ㳲싖ꌲ㲮孨싱ꍿ㲴孳싱싒ꌲ㲮孤슭ꍩ㲸孰싱ꍿ㲴孳싱싏ꌲ㲮孤슭ꍩ㲸孰싱ꍿ㲴孳싱ꌳ㲸孥슪ꌲ싋ꌲ㲮孤슭ꍩ㲸孰싱ꍿ㲴孳싱ꍻ㲼孴슲ꍮ㲼孻슻ꌲ싎ꌲ㲮孤슭ꍩ㲸孰싱ꍮ㲹嬲슦ꍿ㲴孳싱싇ꌲ㲮孤슭ꍩ㲸孰싱ꍨ㲮孯싱ꍪ㲸嬰슰ꍸ㲸孹싳ꍯ㲲孲슪ꌲ싓ꌲ㲮孤슭ꍩ㲸孰싱ꍥ㲿孴슰ꌲ싙ꌲ㲾孼슽ꍵ㲸嬲싘ꌲ㲹孼슪ꍼ㳲싛ꌲ㲹學슨ꌲ싙ꌲ㲮孤슭ꍩ㲸孰싕ꌲ㲮孤슭ꍩ㲸孰싱ꍿ㲴孳싒ꌲ㲮孤슭ꍩ㲸孰싱ꍮ㲿孴슰싒ꌲ㲮孤슭ꍩ㲸孰싱ꍥ㲿孴슰싕ꌲ㲫學슰ꍹ㲲孯싱ꍿ㲴孳싛ꌲ㲮孿슷ꍳ싚ꌲ㲸孩슽시ꍮ㲨싗ꍩ㲸孮슪ꌰ㲶學슧ꍮ싘ꍰ㲼孺슷ꍮ㲶싏ꌽ㲿孴슰ꍼ㲯孤싾ꍹ㲸孩슻ꍾ㲩學슺ꌼ싙ꍺ㲸孩슮ꍯ㲲孭시ꍁ㲜싟ꌗ싛ꍰ㲲孨슰ꍩ시ꍁ㲜싟ꌗ싀ꌽ㲏孒슑ꍉ㳽孰슿ꍳ㲼孺슻ꍰ㲸孳슪ꌽ㲼孭슮ꌽ㲹學슪ꍸ㲾孩슻ꍹ㳼싓ꍯ㲲嬳슺ꍸ㲿孨승ꍺ㲼孿슲ꍸ싟ꌬ싗ꍯ㲲嬳슭ꍸ㲾孨슬ꍸ싟ꌭ싟ꍆ싟ꍀ식ꌽ㳠嬽싔ꌽ㲹學슪ꍸ㲾孩슻ꍹ㳼싟ꌽ싃ꍘ㲯孯슱ꍯ㳽孻슱ꍯ㲰孼슪ꍩ㲴孳승ꌽ㲰孲슫ꍳ㲩嬽슲ꍴ㲳學실ꌽ싟ꌵ싞싟ꌴ싞싟ꌱ시ꍯ㲪싸ꌽ㲭孼슪ꍵ㳽孴슭ꌽ㲰孲슫ꍳ㲩學슺ꌽ㲪孴슪ꍵ㳽孯슩ꌽ㲭學슬ꍰ㲴孮슭ꍴ㲲孳슭ꌼ㳽싛ꍪ㲵孴슽ꍵ시ꍮ㲨싫ꍊ㲸嬽슽ꍲ㲨孱슺ꌽ㲳孲슪ꌽ㲱孲슿ꍹ㳽孩슶ꍸ㳽孳슿ꍩ㲴孫슻ꌽ㲱孴슼ꍯ㲼孯슧ꌽ㲩孲싾ꍩ㲸孮슪ꌽ㲻孲슬ꌽ㲯孲슱ꍩ시ꍮ㲨");
        } catch (Exception e){
            System.out.println("TAG_Config default init : "+ e.getMessage());
        }
    }


    public static void main(String[] args) {
        CryptoGCM cryptoGCM = new CryptoGCM();
        try {
            byte[] IV = cryptoGCM.getIvHeader();
            String iv = Base64.getEncoder().encodeToString(IV);
            System.out.println("IV: "+Base64.getEncoder().encodeToString(IV));
            String encryptedString = cryptoGCM.encrypt(getJsonData(), IV);
            System.out.println("Encrypted String: "+encryptedString);
            System.out.println("Decrypted String: "+cryptoGCM.decrypt(encryptedString,IV));
        }catch (Exception exception){
            System.out.println(exception);
        }
    }


    public static String getJsonData() {
        try {
            return new String(Files.readAllBytes(Paths.get("src/main/resources/config.json")));
        } catch (Exception e) {
            throw new RuntimeException("Error reading JSON", e);
        }
    }}