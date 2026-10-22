package vn.mba.cipher.service;

import java.util.Map;
public interface DiffieHellmanService extends CipherAlgorithmService { Map<String,String> generateDhParameters(); }
