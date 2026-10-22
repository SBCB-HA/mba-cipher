package vn.mba.cipher.service;

import java.util.Map;
public interface RsaService extends CipherAlgorithmService { Map<String,String> generateRsaKeys(); }
